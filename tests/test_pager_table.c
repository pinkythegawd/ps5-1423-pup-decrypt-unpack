/*
 * Host regression test for the SELF pager-table offset lookup.
 *
 * modified for 14.23 by MikePinku (pinkythegawd)
 *
 * Verifies that the 14.23 firmware word maps to the candidate offset, that
 * every table entry remains resolvable, and that lookup is exact-match only.
 */
#include <stdint.h>
#include <stdio.h>

#include "self_decrypt.h"

static int failures = 0;

static void expect_offset(uint32_t fw, uint32_t want) {
  uint32_t got = self_pager_offset_for_fw(fw);
  if (got != want) {
    fprintf(stderr, "FAIL: fw 0x%04x -> 0x%08X (expected 0x%08X)\n",
            (unsigned)fw, (unsigned)got, (unsigned)want);
    failures++;
  }
}

int main(void) {
  const size_t count = sizeof(g_self_pager_tabs) / sizeof(g_self_pager_tabs[0]);

  /* Every entry in the table must resolve to its own offset. */
  for (size_t i = 0; i < count; i++) {
    expect_offset(g_self_pager_tabs[i].fw, g_self_pager_tabs[i].offset);
  }

  /* 14.23 candidate entry and the rest of the 0x1400-0x1423 family. */
  expect_offset(0x1400u, 0xE13E00u);
  expect_offset(0x1420u, 0xE13E00u);
  expect_offset(0x1423u, 0xE13E00u); /* UNVERIFIED on real 14.23 hardware */
  expect_offset(0x1360u, 0xE03910u);

  /* Exact-match only: no range fallback to neighbouring firmware versions. */
  expect_offset(0x1419u, 0u);
  expect_offset(0x1421u, 0u);
  expect_offset(0x1424u, 0u);
  expect_offset(0x1440u, 0u);
  expect_offset(0u, 0u);

  if (failures != 0) {
    fprintf(stderr, "FAIL: %d pager lookup case(s) failed\n", failures);
    return 1;
  }
  printf("OK: pager lookup (0x1423 -> 0x%X; exact match only)\n",
         (unsigned)self_pager_offset_for_fw(0x1423u));
  return 0;
}
