/*
 * self_decrypt.h – entschlüsselt SELF-Dateien ("Signed ELF") mit dem
 * Kernel-Self-Pager der PS5.
 *
 * modified for 14.23 by MikePinku (pinkythegawd)
 * Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
 *
 * Nach dem PUP-Layer (Entschlüsselung über /dev/pup_update0) liegen die
 * einzelnen Firmware-Dateien als SELF vor: ELF-Struktur im Klartext, aber die
 * Segmentdaten sind AES-verschlüsselt. Die Schlüssel bleiben im
 * Sicherheitsprozessor / in den Hardware-Key-Slots – man kann sie nicht
 * auslesen, aber den Kernel bitten, sie zu benutzen.
 *
 * Methode (wie idlesauce/ps5-self-pager, EchoStretch/ps5-app-dumper und
 * ps5-payload-dev/ftpsrv):
 *   1. pagertab[OBJT_VNODE] (Index 2) zeigt normalerweise auf vnodepagerops.
 *      Für die Dauer eines mmap()-Aufrufs wird sie auf selfpagerops (Index 7)
 *      umgebogen – der Kernel behandelt die Datei dann wie ein SELF und
 *      entschlüsselt die Segmente beim Seitenfehler mit den Schlüsseln aus dem
 *      Sicherheitsprozessor.
 *   2. Jedes Segment wird per mmap() mit dem Übergabeparameter
 *      (Segment-Index << 32 | untere 32 Bit der ausgerichteten Adresse für
 *      FW >= 9.00) gemappt; mlock() erzwingt das Entschlüsseln aller Seiten.
 *   3. Die Klartext-Segmente werden zu einer normalen ELF zusammengesetzt.
 *
 * Die Pager-Tabellen-Adresse ist firmwareabhängig
 * (KERNEL_ADDRESS_DATA_BASE + Offset, Tabelle siehe unten). Die Offsets
 * stammen aus ps5-payload-dev/ftpsrv (src/self-prospero.c) und
 * EchoStretch/ps5-app-dumper (source/selfpager.c).
 *
 *   13.60: DATA_BASE + 0xE03910   (mit 13.60-Kernel-Dump verifiziert:
 *                                   pagertab @ 0xffffffff81cd3910,
 *                                   DATA_BASE = 0xffffffff80ed0000;
 *                                   [5] == [8], [7] = selfpagerops)
 *   14.23: DATA_BASE + 0xE13E00   (UNVERIFIED on real 14.23 hardware!
 *                                   Candidate inherited from upstream:
 *                                   offset for the 0x1400–0x1423 family,
 *                                   derived from an earlier kernel dump:
 *                                   pagertab @ 0xffffffff81d03e00,
 *                                   DATA_BASE = 0xffffffff80ef0000;
 *                                   identical to ftpsrv for 0x1400–0x1423)
 */
#ifndef SELF_DECRYPT_H
#define SELF_DECRYPT_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Magic-Werte: 0xEEF51454 = PS5 "Certified File" (SELF/PUP), 0x1D3D154F = PS4 */
#define SELF_PS5_MAGIC       0xEEF51454u
#define SELF_PS4_MAGIC       0x1D3D154Fu
#define SELF_SUPERPAGE_SIZE  0x200000u

/* 0 = keine SELF-Entschlüsselung versuchen, 1 = SELF-Dateien zusätzlich als
 * <datei>.elf entschlüsseln */
#ifndef DECRYPT_SELF
#define DECRYPT_SELF         1
#endif

#ifndef SELF_TMP_PATH
#define SELF_TMP_PATH        "/data/pup1423_self_tmp.self"
#endif

/* SELF-Header (0x20 Bytes) und Eintrag (0x20 Bytes) */
typedef struct {
  uint32_t magic;
  uint8_t  version;
  uint8_t  mode;
  uint8_t  endian;
  uint8_t  attrs;
  uint32_t key_type;
  uint16_t header_size;
  uint16_t meta_size;
  uint64_t file_size;
  uint16_t num_entries;
  uint16_t flags;
} self_head_t;

/* ELF64-Header / Program-Header – nur die Felder, die wir brauchen */
typedef struct {
  unsigned char e_ident[16];
  uint16_t e_type;
  uint16_t e_machine;
  uint32_t e_version;
  uint64_t e_entry;
  uint64_t e_phoff;
  uint64_t e_shoff;
  uint32_t e_flags;
  uint16_t e_ehsize;
  uint16_t e_phentsize;
  uint16_t e_phnum;
  uint16_t e_shentsize;
  uint16_t e_shnum;
  uint16_t e_shstrndx;
} self_ehdr_t;

typedef struct {
  uint32_t p_type;
  uint32_t p_flags;
  uint64_t p_offset;
  uint64_t p_vaddr;
  uint64_t p_paddr;
  uint64_t p_filesz;
  uint64_t p_memsz;
  uint64_t p_align;
} self_phdr_t;

#define SELF_PT_LOAD           0x00000001u
#define SELF_PT_SCE_DYNLIBDATA 0x61000000u
#define SELF_PT_SCE_RELRO      0x61000010u
#define SELF_PT_SCE_COMMENT    0x6FFFFF00u
#define SELF_PT_SCE_VERSION    0x6FFFFF01u

/* Pager-Tabellen-Offsets relativ zu KERNEL_ADDRESS_DATA_BASE */
typedef struct {
  uint32_t fw;      /* kernel_get_fw_version() >> 16, z. B. 0x1360 = 13.60 */
  uint32_t offset;
} self_pager_tab_t;

static const self_pager_tab_t g_self_pager_tabs[] = {
  { 0x0100, 0xC27C40 }, { 0x0101, 0xC27C40 }, { 0x0102, 0xC27C40 },
  { 0x0105, 0xC27C40 }, { 0x0110, 0xC27C40 }, { 0x0111, 0xC27C40 },
  { 0x0112, 0xC27C40 },
  { 0x0113, 0xC27CA0 }, { 0x0114, 0xC27CA0 },
  { 0x0200, 0xC4EF60 },
  { 0x0220, 0xC4EFA0 }, { 0x0225, 0xC4EFA0 }, { 0x0226, 0xC4EFA0 },
  { 0x0230, 0xC4F120 }, { 0x0250, 0xC4F120 }, { 0x0270, 0xC4F120 },
  { 0x0300, 0xCAF8C0 }, { 0x0310, 0xCAF8C0 }, { 0x0320, 0xCAF8C0 },
  { 0x0321, 0xCAF8C0 },
  { 0x0400, 0xD20840 }, { 0x0402, 0xD20840 }, { 0x0403, 0xD20840 },
  { 0x0450, 0xD20840 }, { 0x0451, 0xD20840 },
  { 0x0500, 0xE0FEF0 }, { 0x0502, 0xE0FEF0 }, { 0x0510, 0xE0FEF0 },
  { 0x0550, 0xE0FEF0 },
  { 0x0600, 0xE30410 }, { 0x0602, 0xE30410 }, { 0x0650, 0xE30410 },
  { 0x0700, 0xE310C0 }, { 0x0701, 0xE310C0 },
  { 0x0720, 0xE31180 }, { 0x0740, 0xE31180 }, { 0x0760, 0xE31180 },
  { 0x0761, 0xE31180 },
  { 0x0800, 0xE31250 }, { 0x0820, 0xE31250 }, { 0x0840, 0xE31250 },
  { 0x0860, 0xE31250 },
  { 0x0900, 0xDE0420 }, { 0x0905, 0xDE0420 }, { 0x0920, 0xDE0420 },
  { 0x0940, 0xDE0420 }, { 0x0960, 0xDE0420 },
  { 0x1000, 0xDE04F0 }, { 0x1001, 0xDE04F0 }, { 0x1020, 0xDE04F0 },
  { 0x1040, 0xDE04F0 }, { 0x1060, 0xDE04F0 },
  { 0x1100, 0xDF1940 }, { 0x1120, 0xDF1940 },
  { 0x1140, 0xDF1960 }, { 0x1160, 0xDF1960 },
  { 0x1200, 0xDF2860 }, { 0x1202, 0xDF2860 }, { 0x1220, 0xDF2860 },
  { 0x1240, 0xDF2860 }, { 0x1260, 0xDF2860 }, { 0x1270, 0xDF2860 },
  { 0x1300, 0xE038D0 }, { 0x1320, 0xE038D0 },
  { 0x1340, 0xE03910 }, { 0x1342, 0xE03910 }, { 0x1360, 0xE03910 },
  { 0x1400, 0xE13E00 }, { 0x1410, 0xE13E00 }, { 0x1420, 0xE13E00 },
  /* Compatibility entry preserved from upstream. */
  { 0x1422, 0xE13E00 },
  /* Candidate entry for 14.23; UNVERIFIED on real 14.23 hardware. */
  { 0x1423, 0xE13E00 },
};

/* Exact-match pager table lookup (no range fallback). Returns 0 if the
 * firmware is unknown. The 14.23 mapping is UNVERIFIED on real hardware. */
static inline uint32_t self_pager_offset_for_fw(uint32_t fw) {
  for (size_t i = 0; i < sizeof(g_self_pager_tabs) / sizeof(g_self_pager_tabs[0]); i++) {
    if (g_self_pager_tabs[i].fw == fw) {
      return g_self_pager_tabs[i].offset;
    }
  }
  return 0;
}

#ifdef __PROSPERO__

#include <sys/mman.h>

static intptr_t g_self_pager_tab = 0;
static intptr_t g_self_ops_vnode = 0;
static intptr_t g_self_ops_self  = 0;
static int      g_self_pager_init_done = 0;
static int      g_self_pager_init_rc = -1;

static int self_pager_init(void) {
  uint32_t fw;
  uint32_t off = 0;

  if (g_self_pager_init_done) {
    return g_self_pager_init_rc;
  }
  g_self_pager_init_done = 1;
  fw = (uint32_t)(kernel_get_fw_version() >> 16);
  off = self_pager_offset_for_fw(fw);
  if (off == 0) {
    LOG("  SELF: Firmware 0x%04x kennt keinen Pager-Tabellen-Offset – SELF-Entschlüsselung nicht möglich\n",
        fw);
    g_self_pager_init_rc = -1;
    return -1;
  }

  g_self_pager_tab = KERNEL_ADDRESS_DATA_BASE + (intptr_t)off;
  g_self_ops_vnode = (intptr_t)kernel_getlong(g_self_pager_tab + 2 * 8);
  g_self_ops_self  = (intptr_t)kernel_getlong(g_self_pager_tab + 7 * 8);
  LOG("  SELF: Pager-Tabelle DATA_BASE + 0x%X (0x%llx): vnode=0x%llx self=0x%llx\n",
      off, (unsigned long long)g_self_pager_tab,
      (unsigned long long)g_self_ops_vnode,
      (unsigned long long)g_self_ops_self);
  if (!g_self_ops_vnode || !g_self_ops_self) {
    LOG("  SELF: Pager-Ops konnten nicht gelesen werden\n");
    g_self_pager_init_rc = -1;
    return -1;
  }
  g_self_pager_init_rc = 0;
  return 0;
}

static void *self_mmap_self(void *addr, size_t len, int prot, int flags,
                             int fd, off_t offset) {
  void *data;

  if (kernel_setlong(g_self_pager_tab + 2 * 8, (uint64_t)g_self_ops_self) != 0) {
    LOG("  SELF: kernel_setlong auf pagertab fehlgeschlagen\n");
    return MAP_FAILED;
  }
  data = mmap(addr, len, prot, flags, fd, offset);
  if (kernel_setlong(g_self_pager_tab + 2 * 8, (uint64_t)g_self_ops_vnode) != 0) {
    LOG("  SELF: kernel_setlong (Restore) fehlgeschlagen\n");
    return MAP_FAILED;
  }
  return data;
}

static void *self_map_segment(int fd, const self_phdr_t *phdr, size_t index) {
  off_t offset = (off_t)((uint64_t)index << 32);

  if (kernel_get_fw_version() >= 0x09000000u) {
    /* Ab FW 9.00 muss der Superpage-Anteil der ausgerichteten Adresse in den
     * unteren 32 Bit des mmap-Offsets stehen (self_pager_seg_decode_pindex). */
    uint64_t aligned_vaddr = phdr->p_vaddr & ~((uint64_t)phdr->p_align - 1);
    offset |= (off_t)(aligned_vaddr & (SELF_SUPERPAGE_SIZE - 1));
  }
  return self_mmap_self(NULL, (size_t)phdr->p_filesz, PROT_READ,
                         MAP_PRIVATE | MAP_ALIGNED(phdr->p_align), fd, offset);
}

/* Entschlüsselt die SELF-Datei <fd> zu einer normalen ELF im Speicher.
 * 0 = ok, -1 = Fehler. */
static int self_decrypt_fd(int fd, uint8_t **out_data, size_t *out_size) {
  self_head_t sh;
  self_ehdr_t eh;
  self_phdr_t *phdrs = NULL;
  uint8_t *out = NULL;
  size_t elf_off, out_len = 0;
  int version_index = -1;

  *out_data = NULL;
  *out_size = 0;

  if (pread(fd, &sh, sizeof(sh), 0) != (ssize_t)sizeof(sh)) {
    LOG("  SELF: Header konnte nicht gelesen werden\n");
    return -1;
  }
  if (sh.magic != SELF_PS5_MAGIC && sh.magic != SELF_PS4_MAGIC) {
    LOG("  SELF: kein SELF (magic 0x%08x)\n", sh.magic);
    return -1;
  }
  if (sh.num_entries == 0 || sh.num_entries > 1024) {
    LOG("  SELF: ungültige Segmentanzahl %u\n", sh.num_entries);
    return -1;
  }

  elf_off = sizeof(sh) + (size_t)sh.num_entries * 0x20u;
  if (pread(fd, &eh, sizeof(eh), (off_t)elf_off) != (ssize_t)sizeof(eh)) {
    LOG("  SELF: ELF-Header konnte nicht gelesen werden\n");
    return -1;
  }
  if (memcmp(eh.e_ident, "\x7f" "ELF", 4) != 0) {
    LOG("  SELF: kein ELF-Header bei 0x%zx\n", elf_off);
    return -1;
  }
  if (eh.e_phnum == 0 || eh.e_phnum > 512) {
    LOG("  SELF: ungültige Programm-Header-Anzahl %u\n", eh.e_phnum);
    return -1;
  }

  phdrs = (self_phdr_t *)calloc(eh.e_phnum, sizeof(*phdrs));
  if (!phdrs) {
    return -1;
  }
  if (pread(fd, phdrs, (size_t)eh.e_phnum * sizeof(*phdrs),
             (off_t)(elf_off + sizeof(eh))) !=
      (ssize_t)((size_t)eh.e_phnum * sizeof(*phdrs))) {
    LOG("  SELF: Programm-Header konnten nicht gelesen werden\n");
    goto fail;
  }

  out_len = (size_t)(eh.e_phoff + (uint64_t)eh.e_phnum * sizeof(*phdrs));
  for (uint16_t i = 0; i < eh.e_phnum; i++) {
    const self_phdr_t *p = &phdrs[i];
    if (p->p_type == SELF_PT_SCE_VERSION) {
      version_index = (int)i;
      continue;
    }
    if ((p->p_type == SELF_PT_LOAD || p->p_type == SELF_PT_SCE_DYNLIBDATA ||
         p->p_type == SELF_PT_SCE_RELRO || p->p_type == SELF_PT_SCE_COMMENT) &&
        p->p_filesz > 0) {
      size_t end = (size_t)(p->p_offset + p->p_filesz);
      if (end > out_len) {
        out_len = end;
      }
    }
  }
  if (out_len == 0) {
    LOG("  SELF: keine zu entschlüsselnden Segmente gefunden\n");
    goto fail;
  }

  out = (uint8_t *)calloc(1, out_len);
  if (!out) {
    goto fail;
  }

  for (uint16_t i = 0; i < eh.e_phnum; i++) {
    const self_phdr_t *p = &phdrs[i];
    void *mapped;

    if (p->p_type != SELF_PT_LOAD && p->p_type != SELF_PT_SCE_DYNLIBDATA &&
        p->p_type != SELF_PT_SCE_RELRO && p->p_type != SELF_PT_SCE_COMMENT) {
      continue;
    }
    if (p->p_filesz == 0) {
      continue;
    }
    if (p->p_offset + p->p_filesz > (uint64_t)out_len) {
      LOG("  SELF: Segment %u außerhalb der Ausgabe\n", i);
      goto fail;
    }

    mapped = self_map_segment(fd, p, i);
    if (mapped == MAP_FAILED) {
      LOG("  SELF: mmap Segment %u fehlgeschlagen (errno %d: %s)\n",
          i, errno, strerror(errno));
      goto fail;
    }
    /* mlock erzwingt die Seitenfehler – erst dabei entschlüsselt der Kernel. */
    if (mlock(mapped, (size_t)p->p_filesz) != 0) {
      LOG("  SELF: mlock Segment %u fehlgeschlagen (errno %d: %s)\n",
          i, errno, strerror(errno));
      munmap(mapped, (size_t)p->p_filesz);
      goto fail;
    }
    memcpy(out + p->p_offset, mapped, (size_t)p->p_filesz);
    munmap(mapped, (size_t)p->p_filesz);
  }

  /* PT_SCE_VERSION liegt am Dateiende (nicht verschlüsselt). */
  if (version_index >= 0) {
    const self_phdr_t *vp = &phdrs[version_index];
    off_t file_size = lseek(fd, 0, SEEK_END);
    if (file_size >= (off_t)vp->p_filesz && vp->p_filesz > 0 &&
        (uint64_t)(vp->p_offset + vp->p_filesz) <= (uint64_t)out_len) {
      if (pread(fd, out + vp->p_offset, (size_t)vp->p_filesz,
                 file_size - (off_t)vp->p_filesz) != (ssize_t)vp->p_filesz) {
        LOG("  SELF: Versionssegment konnte nicht gelesen werden\n");
        goto fail;
      }
    }
  }

  /* ELF-Header + Programm-Header vorn in die Ausgabe kopieren. */
  memcpy(out, &eh, sizeof(eh));
  memcpy(out + eh.e_phoff, phdrs, (size_t)eh.e_phnum * sizeof(*phdrs));

  *out_data = out;
  *out_size = out_len;
  free(phdrs);
  return 0;

fail:
  free(out);
  free(phdrs);
  return -1;
}

/* Prüft, ob <path> ein SELF ist, kopiert es ggf. auf die interne SSD (USB-
 * Dateisysteme unterstützen oft kein mmap), entschlüsselt es und schreibt das
 * Ergebnis nach <path>.elf. Gibt 0 zurück, wenn es kein SELF war oder die
 * Entschlüsselung geklappt hat; -1 nur bei SELF-Fehlern (wird geloggt). */
static int self_try_decrypt_file(const char *path, const char *rel) {
  int in = -1, tmp = -1, out = -1;
  uint32_t magic = 0;
  uint8_t *buf = NULL;
  size_t size = 0;
  char out_path[1100];
  int rc = -1;

  if (!DECRYPT_SELF) {
    return 0;
  }
  in = open(path, O_RDONLY);
  if (in < 0) {
    return 0;
  }
  if (pread(in, &magic, sizeof(magic), 0) != (ssize_t)sizeof(magic) ||
      (magic != SELF_PS5_MAGIC && magic != SELF_PS4_MAGIC)) {
    close(in);
    return 0;   /* kein SELF → nichts zu tun */
  }
  LOG("  SELF erkannt: %s (magic %08x) – kopiere nach %s für mmap\n",
      rel, magic, SELF_TMP_PATH);

  if (self_pager_init() != 0) {
    close(in);
    return -1;
  }

  tmp = open(SELF_TMP_PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
  if (tmp < 0) {
    LOG("  SELF: %s konnte nicht angelegt werden: %s\n", SELF_TMP_PATH, strerror(errno));
    close(in);
    return -1;
  }
  {
    uint8_t copybuf[0x10000];
    ssize_t n;
    while ((n = read(in, copybuf, sizeof(copybuf))) > 0) {
      ssize_t off = 0;
      while (off < n) {
        ssize_t w = write(tmp, copybuf + off, (size_t)(n - off));
        if (w <= 0) {
          LOG("  SELF: Schreiben in %s fehlgeschlagen: %s\n", SELF_TMP_PATH, strerror(errno));
          goto cleanup;
        }
        off += w;
      }
    }
    if (n < 0) {
      LOG("  SELF: Lesen von %s fehlgeschlagen: %s\n", path, strerror(errno));
      goto cleanup;
    }
  }
  close(in);
  in = -1;

  if (self_decrypt_fd(tmp, &buf, &size) != 0) {
    LOG("  SELF-Entschlüsselung fehlgeschlagen: %s (Schlüssel auf dieser Firmware/Konsole nicht verfügbar?)\n", rel);
    goto cleanup;
  }

  snprintf(out_path, sizeof(out_path), "%s.elf", path);
  out = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (out < 0) {
    LOG("  SELF: %s konnte nicht erstellt werden: %s\n", out_path, strerror(errno));
    goto cleanup;
  }
  {
    size_t off = 0;
    while (off < size) {
      ssize_t w = write(out, buf + off, size - off);
      if (w <= 0) {
        LOG("  SELF: Schreiben von %s fehlgeschlagen: %s\n", out_path, strerror(errno));
        goto cleanup;
      }
      off += (size_t)w;
    }
  }
  LOG("  SELF entschlüsselt: %s -> %s (%llu Bytes)\n",
      rel, out_path, (unsigned long long)size);
  rc = 0;

cleanup:
  if (in >= 0) close(in);
  if (tmp >= 0) close(tmp);
  if (out >= 0) close(out);
  free(buf);
  unlink(SELF_TMP_PATH);
  return rc;
}

#else /* Host (Tests): SELF-Entschlüsselung nur auf der PS5 möglich */

static inline int self_try_decrypt_file(const char *path, const char *rel) {
  (void)path;
  (void)rel;
  return 0;
}

#endif /* __PROSPERO__ */

#endif /* SELF_DECRYPT_H */
