/* modified for 14.23 by MikePinku (pinkythegawd)
 * Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <io.h>
#include <stdarg.h>
#include <process.h>

#define MAGIC 0x50415550u

int klog_printf(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int r = vprintf(fmt, ap);
  va_end(ap);
  return r;
}

void *mock_aligned_alloc(size_t align, size_t size) {
  void *raw = malloc(size + align + 2 * sizeof(void *));
  if (!raw) return NULL;
  uintptr_t p = ((uintptr_t)raw + 2 * sizeof(void *));
  p = (p + align - 1) & ~(uintptr_t)(align - 1);
  ((uintptr_t *)p)[-1] = (uintptr_t)raw;
  ((uintptr_t *)p)[-2] = MAGIC;
  return (void *)p;
}

void mock_free(void *p) {
  if (!p) return;
  uintptr_t *q = (uintptr_t *)p;
  if (q[-2] == MAGIC) free((void *)q[-1]);
  else free(p);
}

long mock_pread(int fd, void *buf, unsigned int count, long offset) {
  __int64 old = _lseeki64(fd, offset, SEEK_SET);
  if (old < 0) return -1;
  return _read(fd, buf, count);
}

#include <fcntl.h>
#include <stdarg.h>

int mock_open(const char *path, int flags, ...) {
  int mode = 0;
  if (flags & _O_CREAT) {
    va_list ap;
    va_start(ap, flags);
    mode = va_arg(ap, int);
    va_end(ap);
  }
  return _open(path, flags | _O_BINARY, mode);
}

int fsync(int fd) { (void)fd; return 0; }

int (*mock_ioctl_hook)(int fd, unsigned long req, void *arg) = 0;

int ioctl(int fd, unsigned long req, ...) {
  void *arg = 0;
  va_list ap;
  va_start(ap, req);
  arg = va_arg(ap, void *);
  va_end(ap);
  if (mock_ioctl_hook) return mock_ioctl_hook(fd, req, arg);
  (void)fd;
  return -1;
}

#ifndef _PID_T_
typedef int pid_t;
#endif
int getpid(void) { return _getpid(); }

uint64_t kernel_get_ucred_authid(pid_t pid) { (void)pid; return 0; }
int32_t kernel_set_ucred_authid(pid_t pid, uint64_t authid) { (void)pid; (void)authid; return 0; }
int32_t kernel_get_ucred_caps(pid_t pid, uint8_t caps[16]) { (void)pid; memset(caps, 0, 16); return 0; }
int32_t kernel_set_ucred_caps(pid_t pid, const uint8_t caps[16]) { (void)pid; (void)caps; return 0; }
