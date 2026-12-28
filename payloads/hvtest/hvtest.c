/*
 * hvtest.c — minimaler Diagnose-Payload für die PS5
 *
 * Testet NUR: Was funktioniert auf der Konsole?
 *   1. TCP-Verbindung auf 9996
 *   2. /dev/dmem0 öffnen + mmap
 *   3. kernel_copyout (DMAP-Leseversuch)
 *
 * Kein Scanning, kein grosser Buffer — nur Diagnose.
 * Ergebnis wird als Text über TCP gesendet.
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
#include <ps5/kernel.h>

#define PORT 9996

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
    printf("%s", s);
}

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    /* TCP-Server */
    int one = 1;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(PORT);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("hvtest: bind failed\n");
        return 1;
    }
    listen(lfd, 1);
    printf("hvtest: listening on %d\n", PORT);
    int fd = accept(lfd, NULL, NULL);
    close(lfd);
    if (fd < 0) return 1;

    char buf[512];

    /* INFO */
    snprintf(buf, sizeof(buf), "INFO hvtest uid=%d euid=%d fw=0x%08x\n",
             getuid(), geteuid(), kernel_get_fw_version());
    send_str(fd, buf);

    /* Test 1: /dev/dmem0 */
    send_str(fd, "\n== TEST 1: /dev/dmem0 ==\n");
    int dmem = open("/dev/dmem0", O_RDWR);
    if (dmem < 0) {
        snprintf(buf, sizeof(buf), "  open FAILED: %s (errno=%d)\n",
                 strerror(errno), errno);
        send_str(fd, buf);
    } else {
        send_str(fd, "  open OK\n");
        /* mmap Versuch auf 0x64000000 (HV-Kandidat) */
        void *m = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE,
                       MAP_SHARED, dmem, (off_t)0x64000000);
        if (m == MAP_FAILED) {
            snprintf(buf, sizeof(buf), "  mmap 0x64000000 FAILED: %s\n",
                     strerror(errno));
            send_str(fd, buf);
        } else {
            send_str(fd, "  mmap 0x64000000 OK\n");
            /* Erste 16 Bytes lesen */
            uint8_t *p = (uint8_t *)m;
            snprintf(buf, sizeof(buf), "  bytes @ 0x64000000: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                     p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
            send_str(fd, buf);
            munmap(m, 0x4000);
        }
        close(dmem);
    }

    /* Test 2: kernel_copyout auf DMAP */
    send_str(fd, "\n== TEST 2: kernel_copyout DMAP ==\n");
    /* FreeBSD DMAP: 0xfffffe0000000000 + phys */
    uint64_t dmap_test = 0xfffffe0000000000ULL + 0x64000000ULL;
    uint64_t val = 0;
    int rc = kernel_copyout((unsigned long)dmap_test, &val, 8);
    if (rc == 0) {
        snprintf(buf, sizeof(buf), "  DMAP 0x%llx = 0x%016llx (OK)\n",
                 (unsigned long long)dmap_test,
                 (unsigned long long)val);
        send_str(fd, buf);
    } else {
        snprintf(buf, sizeof(buf), "  DMAP 0x%llx FAILED (rc=%d)\n",
                 (unsigned long long)dmap_test, rc);
        send_str(fd, buf);
        /* Alternative DMAP-Basis versuchen */
        dmap_test = 0xfffffe0064000000ULL;
        rc = kernel_copyout((unsigned long)dmap_test, &val, 8);
        if (rc == 0) {
            snprintf(buf, sizeof(buf), "  DMAP-alt 0x%llx = 0x%016llx (OK)\n",
                     (unsigned long long)dmap_test,
                     (unsigned long long)val);
            send_str(fd, buf);
        } else {
            send_str(fd, "  DMAP-alt FAILED\n");
        }
    }

    /* Test 3: kernel_copyout auf bekannte Kernel-Adresse (Kontrolle) */
    send_str(fd, "\n== TEST 3: kernel_copyout Kontrolle ==\n");
    uint64_t kaddr = (uint64_t)KERNEL_ADDRESS_DATA_BASE;
    rc = kernel_copyout((unsigned long)kaddr, &val, 8);
    snprintf(buf, sizeof(buf), "  kernel data 0x%llx: rc=%d val=0x%016llx\n",
             (unsigned long long)kaddr, rc,
             (unsigned long long)val);
    send_str(fd, buf);

    /* Ende */
    send_str(fd, "\n== FERTIG ==\n");
    close(fd);
    return 0;
}
