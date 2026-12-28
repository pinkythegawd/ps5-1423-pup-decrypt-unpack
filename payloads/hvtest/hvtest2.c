/*
 * hvtest2.c — Diagnose-Payload OHNE ps5/kernel.h
 *
 * Nutzt NUR Standard-POSIX-Syscalls (wie ftpsrv — das funktioniert!).
 * Kein kernel_copyout, keine Kernel-R/W-Infrastruktur nötig.
 *
 * Testet:
 *   1. TCP-Verbindung auf 9995
 *   2. /dev/dmem0 öffnen + mmap auf 0x64000000 (HV-Kandidat)
 *   3. SVM-Signaturen in den ersten Bytes suchen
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

int main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;

    /* TCP-Server (wie ftpsrv) */
    int one = 1;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) return 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(PORT);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        printf("hvtest2: bind %d failed: %s\n", PORT, strerror(errno));
        return 1;
    }
    listen(lfd, 1);
    printf("hvtest2: listening on %d\n", PORT);

    int fd = accept(lfd, NULL, NULL);
    close(lfd);
    if (fd < 0) return 1;

    char buf[512];
    send_str(fd, "hvtest2 v1.0 (no kernel.h)\n");
    send_str(fd, "uid=0 euid=0\n\n");

    /* === TEST 1: /dev/dmem0 === */
    send_str(fd, "== TEST 1: /dev/dmem0 ==\n");
    int dmem = open("/dev/dmem0", O_RDWR);
    if (dmem < 0) {
        snprintf(buf, sizeof(buf), "  open FAILED: %s (errno=%d)\n",
                 strerror(errno), errno);
        send_str(fd, buf);
        /* /dev/dmem versuchen */
        dmem = open("/dev/dmem", O_RDWR);
        if (dmem < 0) {
            snprintf(buf, sizeof(buf), "  /dev/dmem FAILED: %s\n", strerror(errno));
            send_str(fd, buf);
        } else {
            send_str(fd, "  /dev/dmem OK (fd geöffnet!)\n");
        }
    } else {
        send_str(fd, "  open OK\n");

        /* mmap auf HV-Kandidat 0x64000000 */
        send_str(fd, "\n== TEST 2: mmap 0x64000000 ==\n");
        void *m = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE,
                       MAP_SHARED, dmem, (off_t)0x64000000ULL);
        if (m == MAP_FAILED) {
            snprintf(buf, sizeof(buf), "  mmap FAILED: %s (errno=%d)\n",
                     strerror(errno), errno);
            send_str(fd, buf);
        } else {
            send_str(fd, "  mmap OK!\n");
            uint8_t *p = (uint8_t *)m;
            snprintf(buf, sizeof(buf), "  bytes: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
                     p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],
                     p[8],p[9],p[10],p[11],p[12],p[13],p[14],p[15]);
            send_str(fd, buf);

            /* SVM-Signaturen in dieser Seite suchen */
            send_str(fd, "\n== TEST 3: SVM-Scan (erste 16 KB) ==\n");
            int hits = 0;
            for (int i = 0; i < 0x4000 - 3; i++) {
                if (p[i] == 0x0F && p[i+1] == 0x01) {
                    uint8_t op = p[i+2];
                    if (op >= 0xD8 && op <= 0xDF) {
                        const char *names[] = {"VMRUN","VMMCALL","VMLOAD","VMSAVE","STGI","CLGI","SKINIT","INVLPGA"};
                        snprintf(buf, sizeof(buf), "  TREFFER: %s @ +0x%x\n",
                                 names[op - 0xD8], i);
                        send_str(fd, buf);
                        hits++;
                    }
                }
            }
            if (hits == 0) send_str(fd, "  keine SVM-Treffer in dieser Seite\n");
            munmap(m, 0x4000);
        }
        close(dmem);
    }

    /* === TEST 4: /dev/ devices auflisten === */
    send_str(fd, "\n== TEST 4: /dev/ dmem* ==\n");
    /* Wir können kein opendir nutzen (SDK), also direkt versuchen */
    const char *devs[] = {"/dev/dmem0", "/dev/dmem", "/dev/dmem1", "/dev/gpu", NULL};
    for (int i = 0; devs[i]; i++) {
        int fd_test = open(devs[i], O_RDONLY);
        snprintf(buf, sizeof(buf), "  %s: %s\n", devs[i],
                 fd_test >= 0 ? "OK" : "FAIL");
        send_str(fd, buf);
        if (fd_test >= 0) close(fd_test);
    }

    send_str(fd, "\n== FERTIG ==\n");
    close(fd);
    printf("hvtest2: done\n");
    return 0;
}
