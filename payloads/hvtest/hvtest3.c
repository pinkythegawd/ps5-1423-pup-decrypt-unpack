/*
 * hvtest3.c — Kartiert die dmem0-Zugriffsgrenzen systematisch.
 *
 * Tests:
 *   1. Kontroll-MMAP auf harmlosen DRAM-Adressen (aus vm_phys_segs)
 *   2. dmem0 UND dmem1 an verschiedenen Adressen
 *   3. pread() statt mmap (Block-Read via read()-Syscall)
 *   4. PROT-Varianten: READ vs READ|WRITE, MAP_SHARED vs PRIVATE
 *   5. Bereichsgrenzen um 0x64000000 abklopfen
 *   6. Verschiedene Seitengrößen und Alignments
 *
 * Kein ps5/kernel.h — nur Standard-POSIX (wie ftpsrv).
 * Port 9995.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

#define PORT 9995

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) return -1;
        p += n; len -= (size_t)n;
    }
    return 0;
}
static void send_str(int fd, const char *s) {
    send_all(fd, s, strlen(s));
}
static int listen_and_accept(uint16_t port) {
    int one = 1;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("bind %u failed: %s\n", port, strerror(errno));
        close(lfd);
        return -1;
    }
    listen(lfd, 1);
    printf("hvtest3: listening on %u\n", port);
    int cfd = accept(lfd, NULL, NULL);
    close(lfd);
    return cfd;
}

/* Testet mmap auf einem Device mit gegebenen Parametern */
static int test_mmap(int fd_tcp, const char *devname, int dev_fd,
                     uint64_t phys, size_t size, int prot, int flags,
                     const char *desc) {
    void *m = mmap(NULL, size, prot, flags, dev_fd, (off_t)phys);
    char buf[512];
    if (m == MAP_FAILED) {
        snprintf(buf, sizeof(buf), "  %-28s 0x%010llx %6zuK  %s\n",
                 desc, (unsigned long long)phys, size / 1024,
                 strerror(errno));
        send_str(fd_tcp, buf);
        return -1;
    } else {
        uint8_t *p = (uint8_t *)m;
        snprintf(buf, sizeof(buf), "  %-28s 0x%010llx %6zuK  OK  [first8: %02x%02x%02x%02x%02x%02x%02x%02x]\n",
                 desc, (unsigned long long)phys, size / 1024,
                 p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7]);
        send_str(fd_tcp, buf);
        munmap(m, size);
        return 0;
    }
}

/* Testet pread auf einem Device */
static int test_pread(int fd_tcp, const char *devname, int dev_fd,
                      uint64_t phys, size_t size) {
    uint8_t buf8[64];
    ssize_t n = pread(dev_fd, buf8, sizeof(buf8), (off_t)phys);
    char buf[512];
    if (n < 0) {
        snprintf(buf, sizeof(buf), "  pread %-8s 0x%010llx: FAILED: %s\n",
                 devname, (unsigned long long)phys, strerror(errno));
        send_str(fd_tcp, buf);
        return -1;
    } else {
        snprintf(buf, sizeof(buf), "  pread %-8s 0x%010llx: %zd B [first8: %02x%02x%02x%02x%02x%02x%02x%02x]\n",
                 devname, (unsigned long long)phys, n,
                 buf8[0],buf8[1],buf8[2],buf8[3],buf8[4],buf8[5],buf8[6],buf8[7]);
        send_str(fd_tcp, buf);
        return 0;
    }
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    int fd = listen_and_accept(PORT);
    if (fd < 0) return 1;

    char buf[512];
    send_str(fd, "hvtest3 v1.0 (dmem boundary mapper)\n");
    send_str(fd, "uid=0 euid=0\n\n");

    /* Devices öffnen */
    int dm0 = open("/dev/dmem0", O_RDWR);
    int dm1 = open("/dev/dmem1", O_RDWR);
    snprintf(buf, sizeof(buf), "dmem0 fd=%d  dmem1 fd=%d\n\n", dm0, dm1);
    send_str(fd, buf);

    /* ================================================================
     * TEST 1: Kontroll-MMAPs auf Kernel-Segmenten (aus vm_phys_segs)
     * ================================================================ */
    send_str(fd, "=== TEST 1: Kontroll-MMAP auf Kernel-Segmenten (dmem0) ===\n");
    if (dm0 >= 0) {
        /* Normale Kernel-Segmente (sollten evtl. funktionieren?) */
        test_mmap(fd, "dmem0", dm0, 0x01000000ULL, 0x4000, PROT_READ, MAP_SHARED, "Kernel SEG2 Start");
        test_mmap(fd, "dmem0", dm0, 0x01001000ULL, 0x4000, PROT_READ, MAP_SHARED, "Kernel SEG2 +4K");
        test_mmap(fd, "dmem0", dm0, 0x60C00000ULL, 0x4000, PROT_READ, MAP_SHARED, "Kernel SEG3 Start");
        test_mmap(fd, "dmem0", dm0, 0x7F800000ULL, 0x4000, PROT_READ, MAP_SHARED, "Kernel SEG5 Start");
        test_mmap(fd, "dmem0", dm0, 0x00100000ULL, 0x4000, PROT_READ, MAP_SHARED, "Kernel SEG1 Start");
    }

    /* ================================================================
     * TEST 2: HV-Region + Grenzen (dmem0 und dmem1)
     * ================================================================ */
    send_str(fd, "\n=== TEST 2: HV-Region + Grenzen ===\n");
    if (dm0 >= 0) {
        send_str(fd, "-- dmem0 --\n");
        test_mmap(fd, "dmem0", dm0, 0x63FF0000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV-1 Seite davor");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV Start (R)");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x4000, PROT_READ|PROT_WRITE, MAP_SHARED, "HV Start (RW)");
        test_mmap(fd, "dmem0", dm0, 0x64001000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV +4K");
        test_mmap(fd, "dmem0", dm0, 0x64100000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV +1MB");
        test_mmap(fd, "dmem0", dm0, 0x64400000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV +4MB (Mitte)");
        test_mmap(fd, "dmem0", dm0, 0x6482B000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV -1 Seite");
        test_mmap(fd, "dmem0", dm0, 0x6482C000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV Ende (SEG4 Start)");
    }
    if (dm1 >= 0) {
        send_str(fd, "-- dmem1 --\n");
        test_mmap(fd, "dmem1", dm1, 0x64000000ULL, 0x4000, PROT_READ, MAP_SHARED, "HV Start (R)");
        test_mmap(fd, "dmem1", dm1, 0x01000000ULL, 0x4000, PROT_READ, MAP_SHARED, "Kernel SEG2");
        test_mmap(fd, "dmem1", dm1, 0x60C00000ULL, 0x4000, PROT_READ, MAP_SHARED, "Kernel SEG3");
    }

    /* ================================================================
     * TEST 3: pread statt mmap
     * ================================================================ */
    send_str(fd, "\n=== TEST 3: pread (Block-Read ohne mmap) ===\n");
    if (dm0 >= 0) {
        test_pread(fd, "dmem0", dm0, 0x64000000ULL, 64);
        test_pread(fd, "dmem0", dm0, 0x01000000ULL, 64);
        test_pread(fd, "dmem0", dm0, 0x60C00000ULL, 64);
    }
    if (dm1 >= 0) {
        test_pread(fd, "dmem1", dm1, 0x64000000ULL, 64);
        test_pread(fd, "dmem1", dm1, 0x01000000ULL, 64);
    }

    /* ================================================================
     * TEST 4: Prot/Flags-Varianten
     * ================================================================ */
    send_str(fd, "\n=== TEST 4: Prot/Flags-Varianten auf 0x64000000 (dmem0) ===\n");
    if (dm0 >= 0) {
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x4000, PROT_READ, MAP_SHARED, "SHARED R");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x4000, PROT_READ, MAP_PRIVATE, "PRIVATE R");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x4000, PROT_WRITE, MAP_SHARED, "SHARED W");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x10000, PROT_READ, MAP_SHARED, "16KB page");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x1000, PROT_READ, MAP_SHARED, "4KB page");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x200000, PROT_READ, MAP_SHARED, "2MB page");
        test_mmap(fd, "dmem0", dm0, 0x64000000ULL, 0x4000, 0x33, MAP_SHARED, "GPU-style (0x33)");
    }

    /* ================================================================
     * TEST 5: Andere Reserved-Regionen (Aeolia, GPU-Mgmt)
     * ================================================================ */
    send_str(fd, "\n=== TEST 5: Andere Reserved-Regionen (dmem0) ===\n");
    if (dm0 >= 0) {
        test_mmap(fd, "dmem0", dm0, 0x7A200000ULL, 0x4000, PROT_READ, MAP_SHARED, "Aeolia Start");
        test_mmap(fd, "dmem0", dm0, 0x34C00000ULL, 0x4000, PROT_READ, MAP_SHARED, "GPU-Mgmt Start");
        test_mmap(fd, "dmem0", dm0, 0x00040000ULL, 0x4000, PROT_READ, MAP_SHARED, "Low-Mem SEG0");
        test_mmap(fd, "dmem0", dm0, 0x0006C000ULL, 0x4000, PROT_READ, MAP_SHARED, "Loch 0 (BIOS?)");
    }

    /* ================================================================
     * TEST 6: read() mit lseek
     * ================================================================ */
    send_str(fd, "\n=== TEST 6: lseek + read ===\n");
    if (dm0 >= 0) {
        off_t off = lseek(dm0, (off_t)0x64000000ULL, SEEK_SET);
        snprintf(buf, sizeof(buf), "  lseek dmem0 0x64000000: %s\n",
                 off >= 0 ? "OK" : strerror(errno));
        send_str(fd, buf);
        if (off >= 0) {
            uint8_t tmp[16];
            ssize_t n = read(dm0, tmp, 16);
            snprintf(buf, sizeof(buf), "  read: %zd %s\n", n,
                     n > 0 ? "OK" : strerror(errno));
            send_str(fd, buf);
        }
    }

    send_str(fd, "\n=== FERTIG ===\n");
    if (dm0 >= 0) close(dm0);
    if (dm1 >= 0) close(dm1);
    close(fd);
    return 0;
}
