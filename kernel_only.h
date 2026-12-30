/*
 * kernel_only.h – kernel.bin-only mode (built with -DKERNEL_ONLY=1).
 *
 * modified for 14.23 by MikePinku (pinkythegawd)
 * Based on the original payload work by KernelKatio88, skydoy and OVERDRIVE.
 *
 * Instead of decrypting the whole PUP and unpacking every component, this
 * mode extracts only kernel.bin (segment ID 5):
 *   1. decrypt the inner PUP header via /dev/pup_update0
 *   2. verify the signature/watermark segments (as the reference does)
 *   3. locate kernel.bin, decrypt only that segment (or its blocks + block
 *      table) via /dev/pup_update0 and inflate it into
 *      <KERNEL_OUT_DIR>/<entry>/kernel.bin
 *   4. decrypt the SELF layer via the kernel self-pager (self_decrypt.h)
 *      -> <KERNEL_OUT_DIR>/<entry>/kernel.bin.elf
 *
 * No full .dec intermediate file and no other PUP components are written.
 */
#ifndef KERNEL_ONLY_H
#define KERNEL_ONLY_H

#ifndef KERNEL_OUT_DIR
#define KERNEL_OUT_DIR  "/mnt/usb0/pup_kernel"
#endif

#define KERNEL_FILE_ID  5u  /* ID 5 = kernel.bin (see PUP.cpp) */

/* Set once kernel.bin was extracted successfully from at least one entry. */
static int kernel_only_any_success = 0;

static int k_write_all(int fd, const uint8_t *buf, size_t len) {
  size_t done = 0;
  while (done < len) {
    ssize_t w = write(fd, buf + done, len - done);
    if (w <= 0) return -1;
    done += (size_t)w;
  }
  return 0;
}

/* Decrypt segment <index> via /dev/pup_update0 and extract it to out_path.
 * Same decrypt rules as decrypt_segment()/decrypt_segment_blocks() and the
 * same inflate rules as extract_segment(), but fused for one segment so no
 * full .dec copy of the PUP is needed. */
static int kernel_extract_segment(const dec_ctx *c, const pup_segment *segs,
                                  uint16_t count, uint16_t index,
                                  const char *out_path) {
  const pup_segment *seg = &segs[index];
  int is_compressed = (seg->flags & 8u) != 0;
  int is_block = (seg->flags & 0x800u) != 0;
  const pup_segment *table = NULL;
  uint16_t table_index = 0;
  uint8_t *table_buf = NULL, *table_plain = NULL, *blk_buf = NULL;
  int out = -1, rc = -1;

  out = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (out < 0) {
    LOG("  Failed to create %s: %s\n", out_path, strerror(errno));
    return -1;
  }

  if (!is_block) {
    uint64_t remaining = seg->compressed_size;
    uint64_t pad, enc_size, plain_size;
    uint8_t *buf;

    if (is_compressed) remaining &= ~0xFull;
    if (remaining == 0) { rc = 0; goto end; }
    buf = (uint8_t *)aligned_buf((size_t)seg->compressed_size);
    if (!buf) goto end;
    pad = seg->compressed_size & 0xFull;
    enc_size = remaining;
    if (seg->compressed_size < enc_size) enc_size = seg->compressed_size;
    if (read_io(c, IO_REL, (off_t)seg->offset, buf, (size_t)enc_size) !=
        (ssize_t)enc_size) {
      LOG("  Failed to read kernel segment #%u\n", index);
      free(buf);
      goto end;
    }
    if (encsrv_decrypt_segment(c->dev_fd, index, buf, (size_t)enc_size) != 0) {
      LOG("  Failed to decrypt kernel segment #%u\n", index);
      free(buf);
      goto end;
    }
    plain_size = remaining - pad;
    if (!is_compressed || enc_size != remaining) plain_size = enc_size;
    if (!is_compressed) {
      rc = k_write_all(out, buf, (size_t)plain_size);
    } else {
      mem_ctx im = { buf, (size_t)plain_size, 0 };
      fd_ctx out_fc = { out };
      rc = pup_inflate(cb_mem_read, &im, cb_fd_write, &out_fc,
                       (size_t)seg->uncompressed_size);
    }
    if (rc != 0) LOG("  Failed to extract kernel segment #%u\n", index);
    free(buf);
    goto end;
  }

  /* Block-based segment: find and decrypt its table segment. */
  if (((index | 0x100u) & 0xF00u) == 0xF00u) {
    LOG("  Segment #%u cannot have a block table\n", index);
    goto end;
  }
  for (uint16_t j = 0; j < count; j++) {
    if ((segs[j].flags & 1u) && (uint32_t)(segs[j].flags >> 20) == index) {
      table_index = j;
      table = &segs[j];
      break;
    }
  }
  if (!table) {
    LOG("  No table segment for kernel segment #%u\n", index);
    goto end;
  }

  {
    size_t table_len = (size_t)table->compressed_size;
    size_t base_len;
    const uint8_t *base;
    const pup_block_info *info = NULL;
    uint64_t block_size, block_count, tail_size, last, compressed_remaining;
    uint64_t uncompressed_remaining, cur_in_rel = 0;
    uint32_t mask;
    size_t blk_cap;

    if (table_len == 0) { rc = 0; goto end; }
    table_buf = (uint8_t *)aligned_buf(table_len);
    if (!table_buf) goto end;
    if (read_io(c, IO_REL, (off_t)table->offset, table_buf, table_len) !=
        (ssize_t)table_len) {
      LOG("  Failed to read kernel table #%u\n", table_index);
      goto end;
    }
    if (encsrv_decrypt_segment(c->dev_fd, table_index, table_buf, table_len) != 0) {
      LOG("  Failed to decrypt kernel table #%u\n", table_index);
      goto end;
    }

    block_size = 1ULL << (((seg->flags & 0xF000u) >> 12) + 12);
    block_count = (block_size + seg->uncompressed_size - 1) / block_size;
    tail_size = seg->uncompressed_size % block_size;
    if (tail_size == 0) tail_size = block_size;

    base = table_buf;
    base_len = table_len;
    if (is_compressed) {
      if (table->flags & 8u) {
        size_t plain_len = (size_t)table->uncompressed_size;
        table_plain = (uint8_t *)aligned_buf(plain_len ? plain_len : 1);
        if (!table_plain) goto end;
        mem_ctx im = { table_buf, table_len, 0 };
        mem_ctx om = { table_plain, plain_len, 0 };
        if (pup_inflate(cb_mem_read, &im, cb_mem_write, &om, plain_len)) {
          LOG("  Failed to inflate kernel table #%u\n", table_index);
          goto end;
        }
        base = table_plain;
        base_len = plain_len;
      }
      if (base_len < (32u + sizeof(pup_block_info)) * block_count) {
        LOG("  Kernel table #%u too small for %llu blocks\n", table_index,
            (unsigned long long)block_count);
        goto end;
      }
      info = (const pup_block_info *)&base[32 * block_count];
    }

    blk_cap = (size_t)block_size + 0x1000;
    blk_buf = (uint8_t *)aligned_buf(blk_cap);
    if (!blk_buf) goto end;

    compressed_remaining = seg->compressed_size;
    uncompressed_remaining = seg->uncompressed_size;
    last = block_count > 0 ? block_count - 1 : 0;
    mask = (seg->flags2 & 1u) ? 0x1ffu : 0xfu;

    for (uint64_t i = 0; i < block_count; i++) {
      uint64_t read_size, uncompressed_read_size = 0;
      uint64_t inflate_in = 0;
      int block_is_compressed = 0;
      int64_t rel;

      if (is_compressed) {
        const pup_block_info *bi = &info[i];
        uint64_t unpadded = (uint64_t)((bi->size & ~mask) - (bi->size & mask));
        read_size = block_size;
        if (unpadded != block_size) {
          read_size = bi->size;
          if (i != last || tail_size != bi->size) {
            read_size &= ~(uint64_t)mask;
            block_is_compressed = 1;
            inflate_in = unpadded;
          }
        }
        rel = bi->offset != 0 ? (int64_t)bi->offset : (int64_t)cur_in_rel;
      } else {
        read_size = compressed_remaining < block_size
                    ? compressed_remaining : block_size;
        rel = (int64_t)cur_in_rel;
      }
      if (read_size == 0) break;
      if (read_size > blk_cap) {
        LOG("  Kernel block %llu/%llu too large (%llu bytes)\n",
            (unsigned long long)i, (unsigned long long)block_count,
            (unsigned long long)read_size);
        goto end;
      }
      if (block_is_compressed && (inflate_in == 0 || inflate_in > read_size)) {
        LOG("  Invalid compressed size for kernel block %llu/%llu\n",
            (unsigned long long)i, (unsigned long long)block_count);
        goto end;
      }
      if (read_io(c, IO_REL, (off_t)((int64_t)seg->offset + rel), blk_buf,
                  (size_t)read_size) != (ssize_t)read_size) {
        LOG("  Failed to read kernel block %llu/%llu\n",
            (unsigned long long)i, (unsigned long long)block_count);
        goto end;
      }
      cur_in_rel = (uint64_t)(rel + (int64_t)read_size);
      if (encsrv_decrypt_segment_block(c->dev_fd, index, (uint16_t)i, blk_buf,
                                       (size_t)read_size, table_buf, table_len) < 0) {
        LOG("  Failed to decrypt kernel block %llu/%llu\n",
            (unsigned long long)i, (unsigned long long)block_count);
        goto end;
      }
      if (lseek(out, (off_t)(i * block_size), SEEK_SET) < 0) {
        LOG("  Failed to seek in %s: %s\n", out_path, strerror(errno));
        goto end;
      }
      if (block_is_compressed) {
        fd_ctx out_fc = { out };
        mem_ctx im = { blk_buf, (size_t)inflate_in, 0 };
        uncompressed_read_size = uncompressed_remaining < block_size
                                 ? uncompressed_remaining : block_size;
        if (pup_inflate(cb_mem_read, &im, cb_fd_write, &out_fc,
                        (size_t)uncompressed_read_size) != 0) {
          LOG("  Inflate failed for kernel block %llu/%llu\n",
              (unsigned long long)i, (unsigned long long)block_count);
          goto end;
        }
      } else {
        /* Raw block: read_size bytes are both stored and plaintext data. */
        uncompressed_read_size = read_size;
        if (k_write_all(out, blk_buf, (size_t)read_size) != 0) {
          LOG("  Failed to write kernel block %llu/%llu\n",
              (unsigned long long)i, (unsigned long long)block_count);
          goto end;
        }
      }
      compressed_remaining = compressed_remaining > read_size
                             ? compressed_remaining - read_size : 0;
      uncompressed_remaining = uncompressed_remaining > uncompressed_read_size
                               ? uncompressed_remaining - uncompressed_read_size : 0;
    }
  }
  rc = 0;
end:
  free(blk_buf);
  free(table_plain);
  free(table_buf);
  if (out >= 0) close(out);
  return rc;
}

static int kernel_only_process_entry(const bls_entry *entry) {
  char name[33];
  char out_dir[768], out_path[1024], elf_path[1100];
  dec_ctx c;
  pup_file_header fh;
  pup_header *header;
  pup_segment *segs;
  uint8_t *header_data = NULL;
  size_t header_size;
  uint16_t count;
  int pup_type = -1;
  int ki = -1;
  int rc = -1;

  memcpy(name, entry->name, 32);
  name[32] = '\0';
  if (name[0] == '\0' || strchr(name, '/') || strstr(name, "..")) {
    LOG("Refusing unsafe BLS entry name\n");
    return -1;
  }
  if (strcmp(name, "PS5UPDATE1.PUP") == 0 ||
      strcmp(name, "PROSPEROUPDATE1.PUP") == 0) {
    pup_type = 1;
  } else if (strcmp(name, "PS5UPDATE2.PUP") == 0 ||
             strcmp(name, "PROSPEROUPDATE2.PUP") == 0) {
    pup_type = 0;
  } else {
    LOG("Unknown BLS entry name '%s', skipping\n", name);
    return 0;
  }

  LOG("Kernel-only mode: entry '%s' (offset %lld)\n", name,
      (long long)entry->block_offset * 512);

  memset(&c, 0, sizeof(c));
  c.pup_type = pup_type;
  c.in_base = (off_t)entry->block_offset * 512;
  c.in_fd = open(g_cfg.input_pup, O_RDONLY);
  if (c.in_fd < 0) {
    LOG("Failed to open %s: %s\n", g_cfg.input_pup, strerror(errno));
    return -1;
  }
  c.dev_fd = open(g_cfg.pup_device, O_RDWR);
  if (c.dev_fd < 0) {
    LOG("Failed to open %s: %s\n", g_cfg.pup_device, strerror(errno));
    close(c.in_fd);
    return -1;
  }

  if (read_io(&c, IO_BASE, 0, &fh, sizeof(fh)) != (ssize_t)sizeof(fh)) {
    LOG("Failed to read PUP entry header!\n");
    goto end;
  }
  if (fh.magic != PUP_MAGIC) {
    LOG("PUP header magic is invalid: %08x\n", fh.magic);
    goto end;
  }
  header_size = (size_t)fh.unknown_0C + (size_t)fh.unknown_0E;
  if (header_size < sizeof(pup_header)) {
    LOG("Invalid PUP header size: %zu\n", header_size);
    goto end;
  }
  header_data = (uint8_t *)aligned_buf(header_size);
  if (!header_data) goto end;
  memcpy(header_data, &fh, sizeof(fh));
  if (header_size > sizeof(fh)) {
    if (read_io(&c, IO_NOSEEK, 0, header_data + sizeof(fh),
                header_size - sizeof(fh)) !=
        (ssize_t)(header_size - sizeof(fh))) {
      LOG("Failed to read rest of PUP entry header!\n");
      goto end;
    }
  }
  if (fh.flags & 1u) {
    LOG("Can't decrypt network PUP!\n");
    goto end;
  }
  if (encsrv_decrypt_header(c.dev_fd, header_data, header_size, c.pup_type) != 0) {
    LOG("Failed to decrypt PUP header!\n");
    goto end;
  }

  header = (pup_header *)header_data;
  segs = (pup_segment *)&header_data[0x20];
  count = header->segment_count;
  if (count == 0 || count > 4096 ||
      0x20u + (size_t)count * sizeof(pup_segment) > header_size) {
    LOG("Invalid segment_count: %u\n", count);
    goto end;
  }

  if (verify_segments(&c, segs, count) < 0) {
    LOG("Segment verification failed\n");
    goto end;
  }

  for (uint16_t i = 0; i < count; i++) {
    uint32_t special = segs[i].flags & 0xF0000000u;
    if (special == 0xE0000000u || special == 0xF0000000u) continue;
    if (segs[i].flags & 1u) continue; /* table segment, not the file itself */
    if ((segs[i].flags >> 20) == KERNEL_FILE_ID) { ki = (int)i; break; }
  }
  if (ki < 0) {
    LOG("kernel.bin (segment ID %u) not found in entry '%s' (skipping)\n",
        KERNEL_FILE_ID, name);
    rc = 0;
    goto end;
  }
  LOG("kernel.bin: segment #%d, flags=0x%08x (%s, %s), compressed=%llu, uncompressed=%llu\n",
      ki, (unsigned)segs[ki].flags,
      (segs[ki].flags & 8u) ? "zlib" : "stored",
      (segs[ki].flags & 0x800u) ? "block-based" : "plain",
      (unsigned long long)segs[ki].compressed_size,
      (unsigned long long)segs[ki].uncompressed_size);

  snprintf(out_dir, sizeof(out_dir), "%s/%s", g_cfg.kernel_out_dir, name);
  if (mkdir_p(out_dir) != 0) {
    LOG("Failed to create %s: %s\n", out_dir, strerror(errno));
    goto end;
  }
  snprintf(out_path, sizeof(out_path), "%s/kernel.bin", out_dir);
  snprintf(elf_path, sizeof(elf_path), "%s.elf", out_path);
  unlink(elf_path);
  unlink(out_path);

  LOG("Decrypting and extracting kernel.bin -> %s\n", out_path);
  if (kernel_extract_segment(&c, segs, count, (uint16_t)ki, out_path) != 0) {
    LOG("kernel.bin extraction failed\n");
    unlink(out_path);
    goto end;
  }
  {
    struct stat st;
    long long got_size = stat(out_path, &st) == 0 ? (long long)st.st_size : -1LL;
    if (got_size < 0 ||
        (uint64_t)got_size != segs[ki].uncompressed_size) {
      LOG("kernel.bin size mismatch (got %lld, expected %llu) - discarding\n",
          got_size, (unsigned long long)segs[ki].uncompressed_size);
      unlink(out_path);
      goto end;
    }
    LOG("kernel.bin written: %lld bytes (matches PUP segment table)\n", got_size);
    kernel_only_any_success = 1;
  }

#if DECRYPT_SELF
  {
    uint32_t kmagic = 0;
    int kfd = open(out_path, O_RDONLY);
    if (kfd < 0 || pread(kfd, &kmagic, sizeof(kmagic), 0) != (ssize_t)sizeof(kmagic)) {
      if (kfd >= 0) close(kfd);
      LOG("Failed to read kernel.bin magic - kernel.bin was still extracted\n");
      goto end;
    }
    close(kfd);
    if (kmagic != SELF_PS5_MAGIC && kmagic != SELF_PS4_MAGIC) {
      LOG("kernel.bin is not a SELF (magic 0x%08x) - extracted file kept, no .elf\n",
          kmagic);
      rc = 0;
      goto end;
    }
  }
  LOG("SELF pass: decrypting kernel.bin via kernel self-pager ...\n");
  if (self_try_decrypt_file(out_path, "kernel.bin") != 0) {
    LOG("SELF decryption of kernel.bin failed - kernel.bin was still extracted\n");
    unlink(elf_path);
    goto end;
  }
  {
    struct stat st;
    uint32_t emagic = 0;
    int efd = open(elf_path, O_RDONLY);
    int valid = efd >= 0 && fstat(efd, &st) == 0 && st.st_size > 0 &&
                pread(efd, &emagic, sizeof(emagic), 0) == (ssize_t)sizeof(emagic) &&
                emagic == 0x464c457fu; /* "\x7fELF" little-endian */
    if (efd >= 0) close(efd);
    if (!valid) {
      LOG("SELF pass produced no valid ELF at %s\n", elf_path);
      unlink(elf_path);
      goto end;
    }
    LOG("Done: %s -> %s (%lld bytes)\n", out_path, elf_path,
        (long long)st.st_size);
  }
#else
  LOG("DECRYPT_SELF=0: SELF pass disabled; only %s was extracted\n", out_path);
#endif
  rc = 0;

end:
  free(header_data);
  if (c.dev_fd >= 0) close(c.dev_fd);
  if (c.in_fd >= 0) close(c.in_fd);
  return rc;
}

#endif /* KERNEL_ONLY_H */
