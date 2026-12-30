/* modified for 14.23 by MikePinku (pinkythegawd) */
#pragma once
#include <stdint.h>
#include <io.h>
#include <direct.h>
#ifndef _SSIZE_T_DEFINED
#define _SSIZE_T_DEFINED
typedef intptr_t ssize_t;
#endif
#ifndef _PID_T_
typedef int pid_t;
#endif
int fsync(int fd);
int getpid(void);
extern int (*mock_ioctl_hook)(int fd, unsigned long req, void *arg);
long mock_pread(int fd, void *buf, unsigned int count, long offset);
void *mock_aligned_alloc(size_t align, size_t size);
void mock_free(void *p);
#define lseek _lseeki64
int mock_open(const char *path, int flags, ...);
#define open mock_open
#define mkdir(p, m) _mkdir(p)
#define aligned_alloc(a, s) mock_aligned_alloc((a), (s))
#define free(p) mock_free(p)
