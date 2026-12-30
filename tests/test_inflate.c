/* modified for 14.23 by MikePinku (pinkythegawd)
 * Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "inflate.h"

typedef struct { FILE *f; } fctx;
typedef struct { uint8_t *p; size_t n, i; } mctx;

static int rd_file(void *c, uint8_t *b, size_t n) {
  return (int)fread(b, 1, n, ((fctx*)c)->f);
}
static int wr_mem(void *c, const uint8_t *b, size_t n) {
  mctx *m = (mctx*)c;
  if (n > m->n - m->i) return -1;
  memcpy(m->p + m->i, b, n);
  m->i += n;
  return 0;
}
static int rd_mem(void *c, uint8_t *b, size_t n) {
  mctx *m = (mctx*)c;
  if (n > m->n - m->i) return -1;
  memcpy(b, m->p + m->i, n);
  m->i += n;
  return (int)n;
}

int main(int argc, char **argv) {
  if (argc != 4) { fprintf(stderr, "usage: t in.zlib expected.bin out_len\n"); return 2; }
  FILE *fin = fopen(argv[1], "rb");
  FILE *fexp = fopen(argv[2], "rb");
  if (!fin || !fexp) return 2;
  fseek(fin, 0, SEEK_END); long zlen = ftell(fin); fseek(fin, 0, SEEK_SET);
  fseek(fexp, 0, SEEK_END); long elen = ftell(fexp); fseek(fexp, 0, SEEK_SET);
  uint8_t *zin = (uint8_t*)malloc(zlen), *exp = (uint8_t*)malloc(elen);
  if (fread(zin, 1, zlen, fin) != (size_t)zlen || fread(exp, 1, elen, fexp) != (size_t)elen) return 2;
  fclose(fin); fclose(fexp);

  size_t want = (size_t)strtoull(argv[3], NULL, 10);
  if (want > (size_t)elen) want = (size_t)elen;

  uint8_t *out = (uint8_t*)malloc(elen + 16);
  memset(out, 0xCC, elen + 16);
  mctx om = { out, elen + 16, 0 };
  fctx fc = { fopen(argv[1], "rb") };
  int rc1 = pup_inflate(rd_file, &fc, wr_mem, &om, want);
  fclose(fc.f);
  if (rc1 != 0 || om.i != want || memcmp(out, exp, want) != 0) {
    fprintf(stderr, "STREAM FAIL rc=%d got=%zu want=%zu\n", rc1, om.i, want);
    return 1;
  }

  memset(out, 0xCC, elen + 16);
  om.i = 0;
  mctx im = { zin, (size_t)zlen, 0 };
  int rc2 = pup_inflate(rd_mem, &im, wr_mem, &om, want);
  if (rc2 != 0 || om.i != want || memcmp(out, exp, want) != 0) {
    fprintf(stderr, "MEM FAIL rc=%d got=%zu want=%zu\n", rc2, om.i, want);
    return 1;
  }
  printf("OK len=%ld want=%zu\n", elen, want);
  return 0;
}
