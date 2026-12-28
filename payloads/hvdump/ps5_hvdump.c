/*
 * ps5_hvdump.c — PS5 14.22 Hypervisor-Region-Dumper (physisch via /dev/dmem0)
 *
 * Nutzt /dev/dmem0 + mmap, um die reservierten physischen Regionen
 * (aus vm_phys_segs im 14.22-Livedump) nach HV-SVM-Signaturen zu scannen.
 *
 * Regionen (aus vm_phys_segs, 14.22 Runtime-BSS):
 *   primary:   0x64000000 - 0x6482C000  (8.17 MB, zwischen Kernel-Segmenten)
 *   aeolia:    0x7A200000 - 0x7F800000  (86 MB)
 *   gpu_mgmt:  0x34C00000 - 0x60C00000  (704 MB, sparse)
 *
 * Signatur-Filter:
 *   VMRUN  (0F 01 C4)  — AMD SVM Anweisung, nur im Hypervisor
 *   VMSAVE (0F 01 C2)
 *   VMLOAD (0F 01 C0)
 *   INVLPGA(0F 01 CF)
 *   NPT-PTE mit XO-Bit (Bit 58 = 0x0400000000000000)
 *
 * Streams Ergebnisse über TCP 0.0.0.0:9997 (Record-Protokoll wie kdump).
 *
 * Build: prospero-clang -O2 -o hvdump.elf ps5_hvdump.c
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#ifndef DUMP_PORT
#define DUMP_PORT 9997
#endif

/* Zielregionen (physisch, aus vm_phys_segs) */
typedef struct {
    uint64_t start;
    uint64_t end;
    const char *name;
    uint64_t step;      /* Scan-Schrittweite (0 = jede Seite) */
} hv_region_t;

static const hv_region_t regions[] = {
    { 0x64000000ULL, 0x6482C000ULL, "primary",   0x4000 },  /* jede 16-KB-Seite */
    { 0x7A200000ULL, 0x7F800000ULL, "aeolia",    0x100000 }, /* erste 16 KB je MB */
    { 0x34C00000ULL, 0x60C00000ULL, "gpu_mgmt",  0x1000000 }, /* erste 16 KB je 16 MB */
};
#define NREGIONS (sizeof(regions) / sizeof(regions[0]))

/* AMD-SVM-Signaturen (AMD64 APM Vol. 2, verifiziert gegen kernel.elf)
 *
 * VMRUN/VMSAVE/VMLOAD/STGI/CLGI/INVLPGA/SKINIT = HV-only (0 echte Treffer im Kernel)
 * VMMCALL = Gast-Hypercall (10 echte Treffer im Kernel, erwartbar)
 *
 * Alle 7 HV-only Opcodes sind equalwertige HV-Indikatoren.
 * VMMCALL nur loggen, nicht als HV-Beweis zaehlen.
 */
static const uint8_t sigs[][4] = {
    { 0x0F, 0x01, 0xD8, 0x00 },  /* VMRUN   — HV startet Gast */
    { 0x0F, 0x01, 0xDA, 0x00 },  /* VMLOAD  — HV laedt Gast-Status */
    { 0x0F, 0x01, 0xDB, 0x00 },  /* VMSAVE  — HV speichert Gast-Status */
    { 0x0F, 0x01, 0xDC, 0x00 },  /* STGI    — HV: Global-Interrupt-Enable */
    { 0x0F, 0x01, 0xDD, 0x00 },  /* CLGI    — HV: Global-Interrupt-Disable */
    { 0x0F, 0x01, 0xDE, 0x00 },  /* SKINIT  — HV: Secure-Init */
    { 0x0F, 0x01, 0xDF, 0x00 },  /* INVLPGA — HV: Gast-TLB-Invalidierung */
};
#define NSIGS (sizeof(sigs) / sizeof(sigs[0]))

/* VMMCALL (Hypercall) — auch im Kernel, NICHT diskriminierend */
#define GUEST_VMMCALL_OPCODE { 0x0F, 0x01, 0xD9 }

static const char *sig_names[] = {
    "VMRUN", "VMLOAD", "VMSAVE", "STGI", "CLGI", "SKINIT", "INVLPGA"
};

#define PAGE_SIZE 0x4000  /* 16 KB GPU-Granularität */

struct hv_rec {
    char     tag[16];
    uint64_t phys;
    uint64_t len;
    uint64_t sig_off;   /* Offset des Treffers in der Seite */
    uint32_t sig_idx;   /* Welche Signatur */
} __attribute__((packed));

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static void send_line(int fd, const char *s) {
    send_all(fd, s, strlen(s));
}

static int listen_host(uint16_t port) {
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("hvdump: bind %u failed: %s\n", port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 1) != 0) {
        printf("hvdump: listen failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    printf("hvdump: listening on 0.0.0.0:%u\n", port);
    int cfd = accept(fd, NULL, NULL);
    close(fd);
    return cfd;
}

/* Scan einer 16-KB-Seite nach AMD-SVM-Signaturen
 * Alle 7 SVM-Opcodes (D8-DD, DE, DF) sind HV-only — verifiziert gegen
 * kernel.elf: 0 echte Treffer (die 2 VMSAVE-Treffer waren LEA-Displacement).
 * VMMCALL (D9) separat loggen — kommt auch im Kernel vor.
 */
static int scan_page(const uint8_t *page, size_t len, int *sig_idx, uint64_t *sig_off) {
    for (size_t i = 0; i + 3 < len; i++) {
        /* VMMCALL pruefen (Gast — nur loggen) */
        if (page[i] == 0x0F && page[i+1] == 0x01 && page[i+2] == 0xD9) {
            *sig_idx = -1;  /* negativ = VMMCALL/Gast */
            *sig_off = i;
            return 2;
        }
        /* HV-only SVM-Opcodes pruefen */
        for (int s = 0; s < (int)NSIGS; s++) {
            if (page[i] == sigs[s][0] && page[i+1] == sigs[s][1] &&
                page[i+2] == sigs[s][2]) {
                *sig_idx = s;
                *sig_off = i;
                return 1;
            }
        }
    }
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    printf("hvdump: starting (fw uid=%d)\n", getuid());

    /* TCP-Server */
    int fd = listen_host(DUMP_PORT);
    if (fd < 0) {
        printf("hvdump: no connection\n");
        return 1;
    }

    char line[512];
    snprintf(line, sizeof(line),
             "INFO hvdump fw_uid=%d port=%d regions=%zu\n",
             getuid(), DUMP_PORT, NREGIONS);
    send_line(fd, line);
    send_line(fd, "BEGIN\n");

    /* /dev/dmem0 öffnen */
    int dmem = open("/dev/dmem0", O_RDWR);
    if (dmem < 0) {
        snprintf(line, sizeof(line), "FATAL dmem0_open: %s\n", strerror(errno));
        send_line(fd, line);
        printf("hvdump: %s", line);
        close(fd);
        return 1;
    }
    printf("hvdump: dmem0 fd=%d\n", dmem);

    /* Puffer für eine Seite */
    uint8_t *page = (uint8_t *)mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        send_line(fd, "FATAL mmap_buf\n");
        close(dmem);
        close(fd);
        return 1;
    }

    int total_hits = 0;
    int total_pages = 0;
    int total_mapped = 0;

    /* Regionen scannen */
    for (size_t r = 0; r < NREGIONS; r++) {
        const hv_region_t *reg = &regions[r];
        uint64_t nsteps = (reg->end - reg->start) / reg->step;
        if (nsteps == 0) nsteps = 1;
        uint64_t pages_this = 0;

        snprintf(line, sizeof(line),
                 "REGION %s 0x%llx-0x%llx step=0x%llx nsteps=%llu\n",
                 reg->name,
                 (unsigned long long)reg->start,
                 (unsigned long long)reg->end,
                 (unsigned long long)reg->step,
                 (unsigned long long)nsteps);
        send_line(fd, line);
        printf("hvdump: %s", line);

        for (uint64_t step = 0; step < nsteps; step++) {
            uint64_t phys = reg->start + step * reg->step;
            if (phys + PAGE_SIZE > reg->end) break;

            /* dmem0 mmap: physische Adresse als Offset */
            void *mapped = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                                MAP_SHARED, dmem, (off_t)phys);
            if (mapped == MAP_FAILED) {
                /* nicht mappbar — weiter */
                continue;
            }
            total_mapped++;
            pages_this++;

            /* Nach AMD-SVM-Signaturen scannen */
            int sig_idx = -1;
            uint64_t sig_off = 0;
            int scan_rc = scan_page((const uint8_t *)mapped, PAGE_SIZE, &sig_idx, &sig_off);
            if (scan_rc == 1) {
                /* HV-TREFFER (VMRUN/VMSAVE/VMLOAD/STGI/CLGI/SKINIT/INVLPGA) */
                total_hits++;
                struct hv_rec rec;
                memset(&rec, 0, sizeof(rec));
                snprintf(rec.tag, sizeof(rec.tag), "HV_%s", sig_names[sig_idx]);
                rec.phys = phys;
                rec.len = PAGE_SIZE;
                rec.sig_off = sig_off;
                rec.sig_idx = (uint32_t)sig_idx;
                send_all(fd, &rec, sizeof(rec));
                send_all(fd, mapped, PAGE_SIZE);

                snprintf(line, sizeof(line),
                         "HV_HIT %s @ 0x%llx +0x%llx (%s)\n",
                         sig_names[sig_idx],
                         (unsigned long long)phys,
                         (unsigned long long)sig_off,
                         reg->name);
                send_line(fd, line);
                printf("hvdump: %s", line);
            } else if (scan_rc == 2) {
                /* VMMCALL (Hypercall) — nur Info, kein HV-Beweis */
                snprintf(line, sizeof(line),
                         "GUEST_VMMCALL @ 0x%llx +0x%llx (%s)\n",
                         (unsigned long long)phys,
                         (unsigned long long)sig_off,
                         reg->name);
                send_line(fd, line);
            }

            munmap(mapped, PAGE_SIZE);
            total_pages++;

            /* Fortschritt alle 64 Seiten */
            if ((step & 63) == 0 && step > 0) {
                snprintf(line, sizeof(line),
                         "PROGRESS %s %llu/%llu pages=%llu hits=%d\n",
                         reg->name,
                         (unsigned long long)step,
                         (unsigned long long)nsteps,
                         (unsigned long long)pages_this,
                         total_hits);
                send_line(fd, line);
            }
        }

        snprintf(line, sizeof(line),
                 "DONE %s pages=%llu mapped=%d\n",
                 reg->name,
                 (unsigned long long)pages_this,
                 total_mapped);
        send_line(fd, line);
        printf("hvdump: %s", line);
    }

    /* Zusammenfassung */
    snprintf(line, sizeof(line),
             "SUMMARY pages=%d mapped=%d hits=%d\n",
             total_pages, total_mapped, total_hits);
    send_line(fd, line);
    printf("hvdump: %s", line);

    /* END-Record */
    struct hv_rec rec;
    memset(&rec, 0, sizeof(rec));
    strcpy(rec.tag, "END");
    send_all(fd, &rec, sizeof(rec));

    munmap(page, PAGE_SIZE);
    close(dmem);
    close(fd);
    printf("hvdump: done\n");
    return 0;
}
