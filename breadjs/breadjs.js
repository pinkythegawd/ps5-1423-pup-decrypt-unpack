#!/usr/bin/env node
/*
 * breadjs — PS5 14.22 PUP decrypt + unpack als JavaScript.
 *
 * 1:1-Port von pup_tool.c + inflate.h (ps5-1422-pup-decrypt-unpack).
 * Gleiche Logik, gleiche CLI (-i/-o/-d/-h), gleiche Exit-Codes (0 ok / 1
 * Fehler / 2 Usage-Fehler), gleiche Ausgabestruktur
 * (dev/, tables/, unknown/, <id>_<name>).
 *
 * Entschlüsselung (Schicht 1, /dev/pup_update0-Oracle) istプラuggbar:
 *   - console: benoetigt die Konsole (ioctl-Oracle, siehe createConsoleOracle)
 *   - xor:     Mock-Oracle fuer synthetische PUPs (Selbsttest)
 * Auf dem PC entpackt breadjs entschlüsselte .dec-Dateien direkt.
 *
 * Nur fuer eigene Forschung. Enthaelt keine Sony-Binaries oder Schluessel.
 */
'use strict';

const fs = require('fs');
const path = require('path');

/* ======================================================================
 * 1) Inflate — Port von inflate.h (streaming RFC 1950/1951)
 *    Stoppt, sobald outLen Bytes erzeugt wurden (wie das C-Original).
 * ====================================================================== */

const INF_WIN = 32768;
const INF_OBUF = 65536;

const LEN_BASE = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,
  67,83,99,115,131,163,195,227,258];
const LEN_EXTRA = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
const DIST_BASE = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,
  1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
const DIST_EXTRA = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
const CL_ORDER = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];

/* Huffman-Symboltabelle: count[16] + symbol[288] (wie pup_huff) */
function huftBuild(lengths, n) {
  const count = new Uint16Array(16);
  const symbol = new Uint16Array(288);
  for (let i = 0; i < n; i++) count[lengths[i]]++;
  if (count[0] === n) return { count, symbol }; /* leer ok */
  let left = 1;
  for (let i = 1; i <= 15; i++) {
    left <<= 1;
    left -= count[i];
    if (left < 0) return null; /* ueberbesetzt */
  }
  const offs = new Int32Array(16);
  offs[1] = 0;
  for (let i = 1; i < 15; i++) offs[i + 1] = offs[i] + count[i];
  for (let i = 0; i < n; i++) {
    if (lengths[i]) symbol[offs[lengths[i]]++] = i;
  }
  return { count, symbol };
}

function huftDecode(st, h) {
  let code = 0, first = 0, index = 0;
  for (let len = 1; len <= 15; len++) {
    const bit = st.bits(1);
    if (bit < 0) return -1;
    code |= bit;
    const count = h.count[len];
    if (code - count < first) return h.symbol[index + (code - first)];
    index += count;
    first += count;
    first <<= 1;
    code <<= 1;
  }
  return -1;
}

/*
 * inflateToBuf(input, outLen) -> Buffer | null
 *   input: Buffer (oder Uint8Array) mit dem zlib-Stream am Anfang
 *   outLen: erwartete Ausgabe-Laenge (wird exakt erzeugt)
 *   Rueckgabe: Buffer(outLen) oder null bei Fehler.
 */
function inflateToBuf(input, outLen) {
  const rd = { pos: 0 };
  const readByte = () => (rd.pos < input.length ? input[rd.pos++] : -1);

  const st = {
    bitbuf: 0, bitcnt: 0,
    bits(n) {
      while (this.bitcnt < n) {
        const c = readByte();
        if (c < 0) return -1;
        this.bitbuf |= c << this.bitcnt;
        this.bitcnt += 8;
      }
      const v = this.bitbuf & ((1 << n) - 1);
      this.bitbuf >>>= n;
      this.bitcnt -= n;
      return v;
    },
  };

  const out = Buffer.alloc(outLen);
  let opos = 0;
  const window = new Uint8Array(INF_WIN);
  let wpos = 0;

  /* 0 = ok, -1 = Fehler, 1 = outLen erreicht */
  const emit = (b) => {
    if (opos >= outLen) return 1;
    window[wpos] = b;
    wpos = (wpos + 1) & (INF_WIN - 1);
    out[opos++] = b;
    return opos === outLen ? 1 : 0;
  };

  const copyDist = (dist, len) => {
    let src = (wpos - dist) & (INF_WIN - 1);
    for (let i = 0; i < len; i++) {
      const rc = emit(window[src]);
      if (rc) return rc;
      src = (src + 1) & (INF_WIN - 1);
    }
    return 0;
  };

  /* zlib-Header (RFC 1950) */
  const h0 = readByte(), h1 = readByte();
  if (h0 < 0 || h1 < 0) return null;
  if ((h0 & 0x0f) !== 8 || (h0 >> 4) > 7) return null;
  if ((((h0 << 8) | h1) & 0xffff) % 31) return null;
  if (h1 & 0x20) return null; /* preset dictionary nicht unterstuetzt */

  let rc = 0;
  outer: for (;;) {
    if (opos >= outLen) break;
    const final = st.bits(1);
    const type = st.bits(2);
    if (final < 0 || type < 0) return null;

    if (type === 0) { /* stored */
      const pad = st.bitcnt & 7;
      st.bitbuf >>>= pad;
      st.bitcnt -= pad;
      const len = st.bits(16);
      const nlen = st.bits(16);
      if (len < 0 || nlen < 0) return null;
      if ((len ^ 0xffff) !== nlen) return null;
      for (let i = 0; i < len; i++) {
        let c;
        if (st.bitcnt >= 8) {
          c = st.bitbuf & 0xff;
          st.bitbuf >>>= 8;
          st.bitcnt -= 8;
        } else {
          c = readByte();
          if (c < 0) return null;
        }
        rc = emit(c);
        if (rc < 0) return null;
        if (rc > 0) break;
      }
    } else if (type === 1 || type === 2) { /* fixed / dynamic Huffman */
      let lit, dist;
      if (type === 1) {
        const ll = new Uint8Array(288), dl = new Uint8Array(32);
        for (let i = 0; i < 144; i++) ll[i] = 8;
        for (let i = 144; i < 256; i++) ll[i] = 9;
        for (let i = 256; i < 280; i++) ll[i] = 7;
        for (let i = 280; i < 288; i++) ll[i] = 8;
        for (let i = 0; i < 32; i++) dl[i] = 5;
        lit = huftBuild(ll, 288);
        dist = huftBuild(dl, 32);
        if (!lit || !dist) return null;
      } else {
        const hlit = st.bits(5), hdist = st.bits(5), hclen = st.bits(4);
        if (hlit < 0 || hdist < 0 || hclen < 0) return null;
        const nlit = hlit + 257, ndist = hdist + 1, nclen = hclen + 4;
        if (nlit > 286 || ndist > 30) return null;
        const clen = new Uint8Array(19);
        for (let i = 0; i < nclen; i++) {
          const v = st.bits(3);
          if (v < 0) return null;
          clen[CL_ORDER[i]] = v;
        }
        const cl = huftBuild(clen, 19);
        if (!cl) return null;

        const lens = new Uint8Array(nlit + ndist);
        let n = 0;
        const total = nlit + ndist;
        while (n < total) {
          const sym = huftDecode(st, cl);
          if (sym < 0) return null;
          if (sym < 16) {
            lens[n++] = sym;
          } else {
            let rep, extra, val = 0;
            if (sym === 16) {
              if (n === 0) return null;
              val = lens[n - 1];
              extra = st.bits(2);
              if (extra < 0) return null;
              rep = 3 + extra;
            } else if (sym === 17) {
              extra = st.bits(3);
              if (extra < 0) return null;
              rep = 3 + extra;
            } else if (sym === 18) {
              extra = st.bits(7);
              if (extra < 0) return null;
              rep = 11 + extra;
            } else {
              return null;
            }
            if (n + rep > total) return null;
            while (rep--) lens[n++] = val;
          }
        }
        lit = huftBuild(lens.subarray(0, nlit), nlit);
        dist = huftBuild(lens.subarray(nlit, nlit + ndist), ndist);
        if (!lit || !dist) return null;
      }

      for (;;) {
        const sym = huftDecode(st, lit);
        if (sym < 0) return null;
        if (sym < 256) {
          rc = emit(sym);
          if (rc < 0) return null;
          if (rc > 0) break;
        } else if (sym === 256) {
          break;
        } else {
          const li = sym - 257;
          if (li < 0 || li >= 29) return null;
          let extra = st.bits(LEN_EXTRA[li]);
          if (extra < 0) return null;
          const length = LEN_BASE[li] + extra;
          const dsym = huftDecode(st, dist);
          if (dsym < 0 || dsym >= 30) return null;
          extra = st.bits(DIST_EXTRA[dsym]);
          if (extra < 0) return null;
          const distance = DIST_BASE[dsym] + extra;
          rc = copyDist(distance, length);
          if (rc < 0) return null;
          if (rc > 0) break;
        }
      }
    } else {
      return null;
    }

    if (rc > 0 || final) break outer;
  }

  return out;
}

/* zlib-Kompression fuer den Mock-Generator (nur Selftest; Node自带 zlib) */
function zlibDeflate(data, level) {
  return require('zlib').deflateSync(data, { level });
}

/* ======================================================================
 * 2) Strukturen, Konstanten, Namens-Map (Port aus pup_tool.c)
 * ====================================================================== */

const BLS_MAGIC = 0x32424c53; /* "SLB2" */
const PUP_MAGIC = 0xeef51454;
const SELF_PS5_MAGIC = 0xeef51454;
const SELF_PS4_MAGIC = 0x1d3d154f;
const BLS_HEADER_SIZE = 0x400;
const SEG_SIZE = 0x20; /* pup_segment */

function u16(b, o) { return b.readUInt16LE(o); }
function u32(b, o) { return b.readUInt32LE(o); }
function u64(b, o) { return Number(b.readBigUInt64LE(o)); }
function w32(b, o, v) { b.writeUInt32LE(v >>> 0, o); }
function w64(b, o, v) { b.writeBigUInt64LE(BigInt(v), o); }

function parseBls(buf) {
  if (u32(buf, 0) !== BLS_MAGIC) throw new Error(`Invalid BLS header magic: ${u32(buf, 0).toString(16)}`);
  const fileCount = u32(buf, 12);
  if (fileCount < 1 || fileCount > 10) throw new Error(`Invalid BLS entry count: ${fileCount}`);
  const entries = [];
  for (let i = 0; i < fileCount; i++) {
    const o = 0x20 + i * 0x30;
    entries.push({
      blockOffset: u32(buf, o),
      size: u32(buf, o + 4),
      name: buf.subarray(o + 16, o + 48).toString('latin1').replace(/\0.*$/, ''),
    });
  }
  return { fileCount, entries };
}

function parsePupHeader(buf) {
  if (u32(buf, 0) !== PUP_MAGIC) throw new Error(`Invalid PUP header magic: ${u32(buf, 0).toString(16)}`);
  const headerSize = u16(buf, 0x0c) + u16(buf, 0x0e);
  const fileFlags = buf[8];
  if (headerSize < 0x20) throw new Error(`Invalid PUP header size: ${headerSize}`);
  const fileSize = u64(buf, 0x10);
  const segmentCount = u16(buf, 0x18);
  if (segmentCount === 0 || segmentCount > 4096) throw new Error(`Invalid segment_count: ${segmentCount}`);
  if (0x20 + segmentCount * SEG_SIZE > headerSize) throw new Error(`segment_count zu gross fuer Header`);
  const segments = [];
  for (let i = 0; i < segmentCount; i++) {
    const o = 0x20 + i * SEG_SIZE;
    segments.push({
      flags: u32(buf, o),
      flags2: u32(buf, o + 4),
      offset: u64(buf, o + 8),
      compressedSize: u64(buf, o + 16),
      uncompressedSize: u64(buf, o + 24),
    });
  }
  return { headerSize, fileFlags, fileSize, segmentCount, segments };
}

/* ID -> Dateiname (wie file_name_for_id in pup_tool.c) */
const FILE_NAMES = {
  0x1: 'eula.xml', 0x2: 'updatemode.self', 0x3: 'emc_salina_a.bin',
  0x4: 'mbr.bin', 0x5: 'kernel.bin', 0x6: 'unk_06.bin', 0x7: 'unk_07.bin',
  0x8: 'unk_08.bin', 0x9: 'unk_09.bin', 0xa: 'CP.bin', 0xb: 'titania.bls',
  0xc: 'version_name.xml', 0xd: 'emc_salina_b.bin', 0xe: 'eap_kbl.bin',
  0xf: 'bd_firm_info.json', 0x10: 'emc_salina_c.bls', 0x11: 'floyd_salina_c.bls',
  0x12: 'usb_pdc_salina_c.bls', 0x14: 'emc_salina_d.bls', 0x15: 'eap_kbl_2.bin',
  0x16: 'font.zip',
  0x100: 'ariel_sec_ldr_a.bin', 0x101: 'oberon_sec_ldr_a.bin',
  0x102: 'oberon_sec_ldr_b.bin', 0x103: 'oberon_sec_ldr_c.bin',
  0x104: 'oberon_sec_ldr_d.bin', 0x105: 'oberon_sec_ldr_e.bin',
  0x106: 'oberon_sec_ldr_f.bin',
  0x2f0: 'qa_test_1.pkg', 0x2f1: 'qa_test_2.pkg', 0x2f2: 'qa_test_3.pkg',
};

/* ID -> Geraete-Image (wie device_name_for_id; "/dev/..." -> "dev/...") */
const DEVICE_NAMES = {
  0x200: '/dev/unk_512.bin', 0x201: '/dev/wlanbt.bin', 0x202: '/dev/unk_514.bin',
  0x203: '/dev/ssd0.system_b', 0x204: '/dev/ssd0.system_ex_b',
  0x205: '/dev/unk_517.bin', 0x206: '/dev/unk_518.bin', 0x207: '/dev/ssd0.preinst',
};

/* wie prepare_out_name: "<id>_<file>" bzw. "<dir>/<id>_<file>" */
function prepareOutName(id, name) {
  const slash = name.lastIndexOf('/');
  if (slash >= 0) {
    const dir = name.slice(0, slash + 1);
    const file = name.slice(slash + 1);
    return `${dir}${id}_${file}`;
  }
  return `${id}_${name}`;
}

function segmentId(seg) { return (seg.flags >>> 20) & 0xfff; }
function isSpecial(seg) {
  /* oberes Nibble (>>> 28 vermeidet das JS-32-Bit-Vorzeichenproblem) */
  const nib = seg.flags >>> 28;
  return nib === 0xe || nib === 0xf;
}

/* Tabellen-Segment fuer Block-Segment #index suchen (wie find_table_segment) */
function findTableSegment(index, segs) {
  if (((index | 0x100) & 0xf00) === 0xf00) return -1;
  for (let j = 0; j < segs.length; j++) {
    if ((segs[j].flags & 1) && segmentId(segs[j]) === index) return j;
  }
  return -2;
}

/* table_owner[] aufbauen und validieren (wie extract_pup) */
function buildTableOwner(segs) {
  const owner = new Int32Array(segs.length).fill(-2);
  for (let i = 0; i < segs.length; i++) {
    if (!(segs[i].flags & 0x800)) continue;
    if (((i | 0x100) & 0xf00) === 0xf00) throw new Error(`Ungueltiger Block-Segment-Index ${i}`);
    const t = findTableSegment(i, segs);
    if (t < 0) throw new Error(`Kein Tabellen-Segment fuer Segment #${i} (rc=${t})`);
    if (owner[t] !== -2) throw new Error(`Tabellen-Segment #${t} mehrfach benutzt`);
    owner[t] = i;
  }
  return owner;
}

/* ======================================================================
 * 3) Decrypt-Oracle (Schicht 1): Konsole (ioctl) oder Mock (xor)
 *
 *  Konsolen-Oracle (/dev/pup_update0), Ioctl-Nummern wie im C-Tool:
 *    0xC0104401  encsrv_verify_blsheader  { buffer, length, unknown }
 *    0xC0184402  encsrv_decrypt_header    { buffer, length, type }
 *    0xC0184403  encsrv_verify_segment    { index, buffer, length } (additional)
 *    0xC0184404  encsrv_verify_segment    { index, buffer, length }
 *    0xC0184405  encsrv_decrypt_segment   { index, buffer, length }
 *    0xC0284406  encsrv_decrypt_segment_block
 *               { entry_index, block_index, block_buffer, block_length,
 *                 table_buffer, table_length }
 *  Fuer den Einsatz in der Kette: sys-Objekt mit open/ioctl/read/write/
 *  lseek an die Native-Syscall-Schicht (elnino native/call.js) ankoppeln.
 * ====================================================================== */

function createConsoleOracle(sys) {
  if (!sys || typeof sys.ioctl !== 'function') {
    throw new Error(
      'Konsole-Oracle benoetigt ein sys-Objekt (open/ioctl/read/write/lseek) — ' +
      'auf dem PC nicht verfuegbar. Nutze eine .dec-Datei als Eingabe ' +
      'oder binde die Syscall-Schicht der Kette ein (siehe createConsoleOracle).');
  }
  return {
    kind: 'console',
    verifyBlsheader(fd, buf) { return sys.ioctl(fd, 0xc0104401, packVerifyBls(buf)); },
    decryptHeader(fd, buf, type) { return sys.ioctl(fd, 0xc0184402, packDecryptHeader(buf, translateType(type))); },
    verifySegment(fd, index, buf, additional) {
      return sys.ioctl(fd, additional ? 0xc0184403 : 0xc0184404, packSegment(index, buf));
    },
    decryptSegment(fd, index, buf) { return sys.ioctl(fd, 0xc0184405, packSegment(index, buf)); },
    decryptSegmentBlock(fd, entryIndex, blockIndex, block, table) {
      return sys.ioctl(fd, 0xc0284406, packBlock(entryIndex, blockIndex, block, table));
    },
  };
}

function translateType(type) {
  switch (type) { case 0: case 3: return 0; case 1: case 4: return 1; case 2: case 5: return 2; default: return 0; }
}

/* ioctl-Argumente (Layout wie encryptsrv_args.h, 64-Bit-Pointer) */
function packVerifyBls(buf) { /* { ptr(8), length(8), unknown(8) } */
  const a = Buffer.alloc(24); a.writeBigUInt64LE(BigInt(buf.address || 0), 0);
  a.writeBigUInt64LE(BigInt(buf.length), 8); return a;
}
function packDecryptHeader(buf, type) { /* { ptr(8), length(8), int type(8) } */
  const a = Buffer.alloc(24); a.writeBigUInt64LE(BigInt(buf.address || 0), 0);
  a.writeBigUInt64LE(BigInt(buf.length), 8); a.writeInt32LE(type, 16); return a;
}
function packSegment(index, buf) { /* { u16 index, pad(6), ptr(8), length(8) } */
  const a = Buffer.alloc(24); a.writeUInt16LE(index, 0);
  a.writeBigUInt64LE(BigInt(buf.address || 0), 8);
  a.writeBigUInt64LE(BigInt(buf.length), 16); return a;
}
function packBlock(entryIndex, blockIndex, block, table) {
  /* { u16, u16, pad(4), ptr(8), len(8), ptr(8), len(8) } = 40 Bytes */
  const a = Buffer.alloc(40);
  a.writeUInt16LE(entryIndex, 0); a.writeUInt16LE(blockIndex, 2);
  a.writeBigUInt64LE(BigInt(block.address || 0), 8);
  a.writeBigUInt64LE(BigInt(block.length), 16);
  a.writeBigUInt64LE(BigInt(table.address || 0), 24);
  a.writeBigUInt64LE(BigInt(table.length), 32);
  return a;
}

/* Mock-Oracle: XOR 0x5A (fuer synthetische PUPs / Selbsttest) */
function createXorOracle(key = 0x5a) {
  const xr = (b) => { const o = Buffer.from(b); for (let i = 0; i < o.length; i++) o[i] ^= key; return o; };
  return {
    kind: 'xor',
    verifyBlsheader() { return 0; },
    /* wie das echte Geraet: die ersten 16 Bytes des PUP-Headers bleiben
     * Klartext (Magic), der Rest wird entschluesselt */
    decryptHeader(fd, buf) { return Buffer.concat([buf.subarray(0, 16), xr(buf.subarray(16))]); },
    verifySegment() { return 0; },
    decryptSegment(fd, buf) { return xr(buf); },
    decryptSegmentBlock(fd, block) { return xr(block); },
  };
}

/* ======================================================================
 * 4) Teil 1: Entschluesselung (BLS-Eintrag -> .dec) — Port von
 *    decrypt_pup_data / decrypt_segment / decrypt_segment_blocks
 * ====================================================================== */

class PupReader {
  constructor(buf, base) { this.buf = buf; this.base = base; this.pos = base; }
  seekAbs(rel) { this.pos = this.base + rel; }
  readAt(rel, len) { return this.buf.subarray(this.base + rel, this.base + rel + len); }
}

function decryptPupData(reader, oracle, pupType, log) {
  const fh = reader.readAt(0, 0x10);
  if (u32(fh, 0) !== PUP_MAGIC) throw new Error(`PUP header magic is invalid: ${u32(fh, 0).toString(16)}`);
  const headerSize = u16(fh, 0x0c) + u16(fh, 0x0e);
  if (headerSize < 0x20) throw new Error(`Invalid PUP header size: ${headerSize}`);

  const header = Buffer.from(reader.readAt(0, headerSize));
  if (fh[8] & 1) throw new Error("Can't decrypt network PUP!");
  const headerPlain = oracle.decryptHeader(0, header);
  if (!Buffer.isBuffer(headerPlain)) throw new Error('Failed to decrypt header');

  const hdr = parsePupHeader(headerPlain);
  const segs = hdr.segments;
  let total = Math.max(hdr.fileSize, headerSize);
  for (const s of segs) total = Math.max(total, s.offset + s.compressedSize);
  const out = Buffer.alloc(total);
  headerPlain.copy(out, 0, 0, headerSize);
  log(`Verifying ${segs.length} segments...`);
  /* verify_segments: zunaechst 0xE..., dann 0xF... (wie im C-Tool) */
  for (let pass = 0; pass < 2; pass++) {
    const want = pass === 0 ? 0xe : 0xf;
    for (let i = 0; i < segs.length; i++) {
      if ((segs[i].flags >>> 28) !== want) continue;
      const buf = Buffer.from(reader.readAt(segs[i].offset, segs[i].compressedSize));
      const rc = oracle.verifySegment(0, i, buf, pass === 0);
      if (rc !== 0) log(`  Failed to verify segment #${i}: ${rc}`);
    }
  }

  log(`Decrypting ${segs.length} segments...`);
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (isSpecial(seg)) continue;
    if (seg.flags & 0x800) {
      const t = findTableSegment(i, segs);
      if (t < 0) { log(`  No table for segment #${i} (rc=${t}), skipping`); continue; }
      decryptSegmentBlocks(reader, oracle, i, seg, segs[t], out, log);
    } else {
      decryptSegment(reader, oracle, i, seg, out, log);
    }
  }
  return out;
}

function decryptSegment(reader, oracle, index, seg, out, log) {
  const isCompressed = (seg.flags & 8) !== 0;
  let remaining = seg.compressedSize;
  if (isCompressed) remaining &= ~0xf;
  if (remaining === 0) return;
  const pad = seg.compressedSize & 0xf;
  const encSize = Math.min(remaining, seg.compressedSize);

  const buf = Buffer.from(reader.readAt(seg.offset, encSize));
  const dec = oracle.decryptSegment(0, buf);
  if (dec === null || dec < 0) { log(`  Failed to decrypt segment #${index}`); throw new Error(`segment ${index}`); }
  const plain = dec === buf ? buf : dec;

  let plainSize = encSize;
  if (isCompressed && encSize === remaining) plainSize = remaining - pad;
  plain.copy(out, seg.offset, 0, plainSize);
}

function decryptSegmentBlocks(reader, oracle, index, seg, tableSeg, out, log) {
  const isCompressed = (seg.flags & 8) !== 0;
  const tableLen = tableSeg.compressedSize;
  if (tableLen === 0) return;

  const tableBuf = Buffer.from(reader.readAt(tableSeg.offset, tableLen));
  const tablePlainRaw = oracle.decryptSegment(0, tableBuf);
  const tableEnc = tablePlainRaw === tableBuf ? tableBuf : tablePlainRaw;
  if (tableEnc === null || tableEnc < 0) throw new Error(`table decrypt ${index}`);

  const blockSize = 1 << (((seg.flags & 0xf000) >> 12) + 12);
  const blockCount = Math.ceil(seg.uncompressedSize / blockSize);
  const tailSize = seg.uncompressedSize % blockSize || blockSize;

  let info = null;
  let base = tableEnc, baseLen = tableLen;
  if (isCompressed) {
    if (tableSeg.flags & 8) {
      const plainLen = tableSeg.uncompressedSize;
      base = inflateToBuf(tableEnc, plainLen);
      if (!base) throw new Error(`  Failed to inflate table for segment #${index}`);
      baseLen = plainLen;
    }
    const need = (32 + 8) * blockCount;
    if (baseLen !== need) log(`  Strange segment #${index} table: ${baseLen} vs ${need}`);
    if (baseLen < need) throw new Error(`  Table too small for ${blockCount} blocks`);
    info = base.subarray(32 * blockCount, baseLen);
  }

  const last = blockCount > 0 ? blockCount - 1 : 0;
  const mask = (seg.flags2 & 1) ? 0x1ff : 0xf;
  let blockErrors = 0;
  let cursor = seg.offset;
  const offsetMode = isCompressed && u32(info, 0) !== 0;

  for (let i = 0; i < blockCount; i++) {
    let readSize;
    let blockOffset = 0;
    if (isCompressed) {
      const bi = info.subarray(i * 8, i * 8 + 8);
      const bOff = u32(bi, 0), bSize = u32(bi, 4);
      const unpadded = (bSize & ~mask) - (bSize & mask);
      readSize = blockSize;
      if (unpadded !== blockSize) {
        readSize = bSize;
        if (i !== last || tailSize !== bSize) readSize &= ~mask;
      }
      if (offsetMode) blockOffset = bOff;
    } else {
      readSize = Math.min(seg.compressedSize - (cursor - seg.offset), blockSize);
    }

    const rel = offsetMode ? seg.offset + blockOffset : cursor;
    const blk = Buffer.from(reader.readAt(rel, readSize));
    if (blk.length !== readSize) throw new Error(`  Failed to read block ${i}/${blockCount} for segment #${index}`);
    const dec = oracle.decryptSegmentBlock(0, blk);
    const plain = dec === blk ? blk : dec;
    if (plain === null || plain < 0) {
      log(`  Failed to decrypt block ${i} of segment #${index}`);
      blockErrors++;
    }
    plain.copy(out, rel, 0, readSize);
    cursor = rel + readSize;
  }
  if (blockErrors > 0) {
    log(`  Segment #${index}: ${blockErrors} of ${blockCount} blocks failed to decrypt`);
    throw new Error(`block errors ${index}`);
  }
}

/* ======================================================================
 * 5) Teil 2: Extraktion (.dec -> Dateien) — Port von
 *    extract_pup / extract_segment
 * ====================================================================== */

function mkdirP(p) { fs.mkdirSync(p, { recursive: true }); }

function extractSegment(dec, segs, index, outPath, log) {
  const seg = segs[index];
  let out = null;

  try {
    if (!(seg.flags & 0x800)) { /* nicht blockbasiert */
      const src = dec.subarray(seg.offset, seg.offset + seg.compressedSize);
      if (!(seg.flags & 8)) {
        out = Buffer.from(src);
      } else {
        const r = inflateToBuf(src, seg.uncompressedSize);
        if (!r) throw new Error('inflate failed');
        out = r;
      }
    } else {
      /* blockbasiert: Tabellen-Segment suchen */
      const t = findTableSegment(index, segs);
      if (t < 0) throw new Error(`    No table segment for #${index}`);
      const table = segs[t];

      const blockSize = 1 << (((seg.flags & 0xf000) >> 12) + 12);
      const blockCount = Math.ceil(seg.uncompressedSize / blockSize);
      const tailSize = seg.uncompressedSize % blockSize || blockSize;

      let infos = null;
      let tableBuf = null;
      if (seg.flags & 8) {
        if (table.flags & 8) {
          tableBuf = inflateToBuf(
            dec.subarray(table.offset, table.offset + table.compressedSize),
            table.uncompressedSize);
          if (!tableBuf) throw new Error('table inflate failed');
        } else {
          tableBuf = dec.subarray(table.offset, table.offset + table.compressedSize);
        }
        if (tableBuf.length < (32 + 8) * blockCount) throw new Error(`    Table #${t} too small`);
        infos = tableBuf.subarray(32 * blockCount, tableBuf.length);
      }

      out = Buffer.alloc(seg.uncompressedSize);
      const mask = (seg.flags2 & 1) ? 0x1ff : 0xf;
      const last = blockCount > 0 ? blockCount - 1 : 0;
      let cursor = seg.offset;
      let uncompRemaining = seg.uncompressedSize;

      for (let i = 0; i < blockCount; i++) {
        let compressedReadSize = 0;
        let uncompressedReadSize = 0;
        let blockIsCompressed = false;
        let bi = null;

        if (seg.flags & 8) {
          bi = infos.subarray(i * 8, i * 8 + 8);
          const bOff = u32(bi, 0), bSize = u32(bi, 4);
          const unpadded = (bSize & ~mask) - (bSize & mask);
          compressedReadSize = blockSize;
          if (unpadded !== blockSize) {
            compressedReadSize = bSize;
            if (i !== last || tailSize !== bSize) {
              compressedReadSize &= ~mask;
              blockIsCompressed = true;
            }
          }
          if (bOff !== 0) cursor = seg.offset + bOff;
        } else {
          compressedReadSize = Math.min(seg.compressedSize - (cursor - seg.offset), blockSize);
        }

        if (blockIsCompressed) {
          const pad = u32(bi, 4) & mask;
          const toRead = compressedReadSize > pad ? compressedReadSize - pad : 0;
          const blk = dec.subarray(cursor, cursor + toRead);
          uncompressedReadSize = Math.min(uncompRemaining, blockSize);
          const r = inflateToBuf(blk, uncompressedReadSize);
          if (!r) {
            log(`    Inflate failed for block ${i} of entry #${index}`);
            throw new Error('block inflate');
          }
          r.copy(out, i * blockSize);
        } else {
          dec.copy(out, i * blockSize, cursor, cursor + compressedReadSize);
        }

        cursor += compressedReadSize;
        uncompRemaining = uncompRemaining > uncompressedReadSize
          ? uncompRemaining - uncompressedReadSize : 0;
      }
    }

    mkdirP(path.dirname(outPath));
    fs.writeFileSync(outPath, out);
    return out.length;
  } catch (e) {
    try { if (fs.existsSync(outPath)) fs.unlinkSync(outPath); } catch (_) {}
    throw e;
  }
}

function selfMagic(buf) {
  if (!buf || buf.length < 4) return 0;
  return u32(buf, 0);
}

function extractPup(dec, outDir, log, opts = {}) {
  const pager = opts.selfPager || null;
  const hdr = parsePupHeader(dec);
  const segs = hdr.segments;
  const owner = buildTableOwner(segs);

  mkdirP(outDir);
  const extracted = [];
  let ok = 0, failed = 0;

  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (isSpecial(seg)) continue;

    const id = segmentId(seg);
    let rel;
    if (owner[i] < 0) {
      const nm = FILE_NAMES[id] || DEVICE_NAMES[id];
      if (nm) {
        let prepared = prepareOutName(id, nm);
        while (prepared.startsWith('/')) prepared = prepared.slice(1);
        rel = prepared;
      } else {
        rel = `unknown/${id}.img`;
      }
    } else {
      const ownerId = segmentId(segs[owner[i]]);
      rel = `tables/${id}_for_${ownerId}.img`;
    }

    const full = path.join(outDir, rel);
    log(`  Extracting ${rel} (${seg.uncompressedSize} bytes)`);
    try {
      const size = extractSegment(dec, segs, i, full, log);
      ok++;
      extracted.push(full);
      void size;
    } catch (e) {
      log(`  Failed to extract ${rel} (continuing): ${e.message}`);
      failed++;
    }
  }
  log(`  Extraction complete: ${outDir} (${ok} ok, ${failed} failed)`);

  /* SELF-Pass: magic pruefen; mit Self-Pager (Port von self_decrypt.h)
   * als <datei>.elf entschluesseln — braucht die Konsole (sys-Interface). */
  if (extracted.length > 0) {
    log(`  SELF-Pass: checking ${extracted.length} extracted file(s) ...`);
    for (const f of extracted) {
      const m = selfMagic(fs.readFileSync(f).subarray(0, 4));
      if (m === SELF_PS5_MAGIC || m === SELF_PS4_MAGIC) {
        if (pager) {
          try {
            const elf = pager.decryptBuffer(fs.readFileSync(f));
            if (elf) {
              fs.writeFileSync(`${f}.elf`, elf);
              log(`    SELF entschlüsselt: ${f} -> ${f}.elf (${elf.length} B)`);
            } else {
              log(`    SELF-Entschlüsselung fehlgeschlagen: ${f}`);
            }
          } catch (e) {
            log(`    SELF-Fehler bei ${f}: ${e.message}`);
          }
        } else {
          log(`    SELF erkannt: ${f} (PS5/PS4) — Entschlüsselung via createSelfPager(sys) auf der Konsole`);
        }
      }
    }
  }
  return failed > 0 ? -1 : 0;
}

/* ======================================================================
 * 6) SELF-Entschlüsselung — Port von self_decrypt.h (Kernel-Self-Pager)
 *
 *    Methode: pagertab[2] (vnodepagerops) fuer einen mmap()-Aufruf auf
 *    pagertab[7] (selfpagerops) umbiegen -> der Kernel entschlüsselt die
 *    SELF-Segmente beim Seitenfehler (mlock) mit den Keys aus dem
 *    Sicherheitsprozessor. Ausgabe: normale ELF.
 *
 *    sys-Interface (an die Native-Schicht der Kette ankoppeln):
 *      fw:            0x1422 (kernel fw >> 16)
 *      dataBase:      0xffffffff80ef0000n  (KERNEL_ADDRESS_DATA_BASE)
 *      kernelRead64(addrBigInt) -> BigInt   (kernel_copyout, 8 B)
 *      kernelWrite64(addrBigInt, BigInt)    (kernel_copyin, 8 B)
 *      mmap(fd, len, offset, align) -> BigInt addr
 *                    (PROT_READ | MAP_PRIVATE | MAP_ALIGNED(align))
 *      mlock(addr, len) / munmap(addr, len)
 *      readMem(addr, len) -> Uint8Array      (gemappten Speicher lesen)
 *      pread(fd, len, off) -> Buffer, fileSize(fd) -> Number
 *      openTmp(buffer, name) -> fd           (auf /data, mmap-fähig)
 *      close(fd), unlink(name)
 * ====================================================================== */

const SELF_SUPERPAGE_SIZE = 0x200000;
const SELF_PT_LOAD = 0x00000001;
const SELF_PT_SCE_DYNLIBDATA = 0x61000000;
const SELF_PT_SCE_RELRO = 0x61000010;
const SELF_PT_SCE_COMMENT = 0x6fffff00;
const SELF_PT_SCE_VERSION = 0x6fffff01;

/* Pager-Tabellen-Offsets relativ zu KERNEL_ADDRESS_DATA_BASE
 * (wie g_self_pager_tabs in self_decrypt.h, aus ftpsrv/ps5-app-dumper) */
const SELF_PAGER_TABS = [
  [0x0100, 0xc27c40], [0x0101, 0xc27c40], [0x0102, 0xc27c40],
  [0x0105, 0xc27c40], [0x0110, 0xc27c40], [0x0111, 0xc27c40], [0x0112, 0xc27c40],
  [0x0113, 0xc27ca0], [0x0114, 0xc27ca0],
  [0x0200, 0xc4ef60],
  [0x0220, 0xc4efa0], [0x0225, 0xc4efa0], [0x0226, 0xc4efa0],
  [0x0230, 0xc4f120], [0x0250, 0xc4f120], [0x0270, 0xc4f120],
  [0x0300, 0xcaf8c0], [0x0310, 0xcaf8c0], [0x0320, 0xcaf8c0], [0x0321, 0xcaf8c0],
  [0x0400, 0xd20840], [0x0402, 0xd20840], [0x0403, 0xd20840],
  [0x0450, 0xd20840], [0x0451, 0xd20840],
  [0x0500, 0xe0fef0], [0x0502, 0xe0fef0], [0x0510, 0xe0fef0], [0x0550, 0xe0fef0],
  [0x0600, 0xe30410], [0x0602, 0xe30410], [0x0650, 0xe30410],
  [0x0700, 0xe310c0], [0x0701, 0xe310c0],
  [0x0720, 0xe31180], [0x0740, 0xe31180], [0x0760, 0xe31180], [0x0761, 0xe31180],
  [0x0800, 0xe31250], [0x0820, 0xe31250], [0x0840, 0xe31250], [0x0860, 0xe31250],
  [0x0900, 0xde0420], [0x0905, 0xde0420], [0x0920, 0xde0420],
  [0x0940, 0xde0420], [0x0960, 0xde0420],
  [0x1000, 0xde04f0], [0x1001, 0xde04f0], [0x1020, 0xde04f0],
  [0x1040, 0xde04f0], [0x1060, 0xde04f0],
  [0x1100, 0xdf1940], [0x1120, 0xdf1940],
  [0x1140, 0xdf1960], [0x1160, 0xdf1960],
  [0x1200, 0xdf2860], [0x1202, 0xdf2860], [0x1220, 0xdf2860],
  [0x1240, 0xdf2860], [0x1260, 0xdf2860], [0x1270, 0xdf2860],
  [0x1300, 0xe038d0], [0x1320, 0xe038d0],
  [0x1340, 0xe03910], [0x1342, 0xe03910], [0x1360, 0xe03910],
  [0x1400, 0xe13e00], [0x1410, 0xe13e00], [0x1420, 0xe13e00],
  [0x1422, 0xe13e00], [0x1423, 0xe13e00],
];

function createSelfPager(sys, log = () => {}) {
  let pagerTab = null;
  let opsVnode = 0n;
  let opsSelf = 0n;
  let initRc = null;

  /* self_pager_init: Offset je Firmware suchen, Ops lesen */
  function init() {
    if (initRc !== null) return initRc;
    let off = 0;
    for (const [f, o] of SELF_PAGER_TABS) {
      if (f === sys.fw) { off = o; break; }
    }
    if (off === 0) {
      log(`  SELF: Firmware 0x${sys.fw.toString(16)} ohne Pager-Tabellen-Offset`);
      initRc = -1;
      return -1;
    }
    pagerTab = sys.dataBase + BigInt(off);
    opsVnode = sys.kernelRead64(pagerTab + 16n);   /* pagertab[2] */
    opsSelf = sys.kernelRead64(pagerTab + 56n);    /* pagertab[7] */
    log(`  SELF: Pager-Tabelle DATA_BASE + 0x${off.toString(16)}: vnode=0x${opsVnode.toString(16)} self=0x${opsSelf.toString(16)}`);
    if (opsVnode === 0n || opsSelf === 0n) { initRc = -1; return -1; }
    initRc = 0;
    return 0;
  }

  /* self_mmap_self: pagertab[2] tauschen, mmap, zuruecksetzen */
  function mmapSelf(fd, len, offset, align) {
    if (sys.kernelWrite64(pagerTab + 16n, opsSelf) !== 0) return null;
    const addr = sys.mmap(fd, len, offset, align);
    if (sys.kernelWrite64(pagerTab + 16n, opsVnode) !== 0) return null;
    return addr;
  }

  /* self_map_segment: mmap-Offset = (Index << 32) | Superpage-Anteil (FW >= 9.00) */
  function mapSegment(fd, p, index) {
    let offset = BigInt(index) << 32n;
    if (sys.fw >= 0x0900) {
      const aligned = p.vaddr & ~BigInt(p.align - 1n);
      offset |= aligned & BigInt(SELF_SUPERPAGE_SIZE - 1);
    }
    return mmapSelf(fd, p.filesz, offset, p.align);
  }

  /* self_decrypt_fd: komplette SELF -> ELF im Speicher */
  function decryptFd(fd) {
    const sh = sys.pread(fd, 0x20, 0);
    if (!sh) return null;
    const magic = u32(sh, 0);
    if (magic !== SELF_PS5_MAGIC && magic !== SELF_PS4_MAGIC) return null;
    const numEntries = u16(sh, 0x18);
    if (numEntries === 0 || numEntries > 1024) return null;

    const elfOff = 0x20 + numEntries * 0x20;
    const eh = sys.pread(fd, 0x40, elfOff);
    if (!eh || eh.subarray(0, 4).toString('latin1') !== '\x7fELF') return null;
    const phnum = u16(eh, 0x38);
    const phoff = u64(eh, 0x20);
    if (phnum === 0 || phnum > 512) return null;

    const phdrBlock = sys.pread(fd, phnum * 0x38, elfOff + 0x40);
    if (!phdrBlock) return null;
    const phdrs = [];
    for (let i = 0; i < phnum; i++) {
      const o = i * 0x38;
      phdrs.push({
        type: u32(phdrBlock, o), flags: u32(phdrBlock, o + 4),
        offset: BigInt(u64(phdrBlock, o + 8)),
        vaddr: BigInt(u64(phdrBlock, o + 0x10)),
        filesz: BigInt(u64(phdrBlock, o + 0x20)),
        align: BigInt(u64(phdrBlock, o + 0x30)),
      });
    }

    /* Ausgabegroesse: phdr-Tabelle + alle relevanten Segmente */
    let outLen = phoff + phnum * 0x38;
    let versionIndex = -1;
    for (let i = 0; i < phnum; i++) {
      const p = phdrs[i];
      if (p.type === SELF_PT_SCE_VERSION) { versionIndex = i; continue; }
      if ((p.type === SELF_PT_LOAD || p.type === SELF_PT_SCE_DYNLIBDATA ||
           p.type === SELF_PT_SCE_RELRO || p.type === SELF_PT_SCE_COMMENT) && p.filesz > 0n) {
        const end = p.offset + p.filesz;
        if (end > outLen) outLen = end;
      }
    }
    if (outLen === 0) return null;
    outLen = Number(outLen);

    const out = Buffer.alloc(outLen);

    for (let i = 0; i < phnum; i++) {
      const p = phdrs[i];
      if (p.type !== SELF_PT_LOAD && p.type !== SELF_PT_SCE_DYNLIBDATA &&
          p.type !== SELF_PT_SCE_RELRO && p.type !== SELF_PT_SCE_COMMENT) continue;
      if (p.filesz === 0n) continue;
      if (p.offset + p.filesz > outLen) return null;

      const addr = mapSegment(fd, p, i);
      if (addr === null) { log(`  SELF: mmap Segment ${i} fehlgeschlagen`); return null; }
      if (sys.mlock(addr, p.filesz) !== 0) {
        sys.munmap(addr, p.filesz);
        log(`  SELF: mlock Segment ${i} fehlgeschlagen`);
        return null;
      }
      const data = sys.readMem(addr, Number(p.filesz));
      if (!data) { sys.munmap(addr, p.filesz); return null; }
      Buffer.from(data).copy(out, Number(p.offset));
      sys.munmap(addr, p.filesz);
    }

    /* PT_SCE_VERSION liegt (unklartext) am Dateiende */
    if (versionIndex >= 0) {
      const vp = phdrs[versionIndex];
      const fileSize = sys.fileSize(fd);
      if (fileSize >= Number(vp.filesz) && vp.filesz > 0n &&
          Number(vp.offset + vp.filesz) <= outLen) {
        const vdata = sys.pread(fd, Number(vp.filesz), Number(fileSize - Number(vp.filesz)));
        if (!vdata) return null;
        vdata.copy(out, Number(vp.offset));
      }
    }

    /* ELF-Header + Programm-Header vorn in die Ausgabe */
    eh.copy(out, 0);
    phdrBlock.copy(out, Number(phoff), 0, phnum * 0x38);
    return out;
  }

  /* self_try_decrypt_file: Buffer -> ELF-Buffer (tmp-Datei via sys.openTmp,
   * da USB/exFAT oft kein mmap unterstuetzt) */
  function decryptBuffer(buf) {
    if (init() !== 0) return null;
    const m = selfMagic(buf);
    if (m !== SELF_PS5_MAGIC && m !== SELF_PS4_MAGIC) return null;
    const name = 'breadjs_self_tmp.self';
    const fd = sys.openTmp(buf, name);
    if (fd === null || fd === undefined) return null;
    try {
      return decryptFd(fd);
    } finally {
      sys.close(fd);
      if (sys.unlink) sys.unlink(name);
    }
  }

  return { init, decryptBuffer, decryptFd };
}

/* ======================================================================
 * 7) BLS-Verarbeitung + CLI (wie process_entry / main)
 * ====================================================================== */

function processEntry(pupBuf, entry, oracle, decDir, outRoot, log) {
  const name = entry.name;
  if (!name || name.includes('/') || name.includes('..')) throw new Error('Refusing unsafe BLS entry name');
  if (!/^(PS5|PROSPERO)UPDATE[12]\.PUP$/.test(name)) {
    log(`Unknown BLS entry name '${name}', skipping`);
    return 0;
  }
  const pupType = /UPDATE1\.PUP$/.test(name) ? 1 : 0;

  const reader = new PupReader(pupBuf, entry.blockOffset * 512);
  const decPath = path.join(decDir, `${name}.dec`);
  const outDir = path.join(outRoot, name);

  log(`Decrypting '${name}' (offset ${entry.blockOffset * 512}) -> ${decPath}`);
  const dec = decryptPupData(reader, oracle, pupType, log);
  mkdirP(path.dirname(decPath));
  fs.writeFileSync(decPath, dec);

  log(`Unpacking ${decPath} -> ${outDir}`);
  return extractPup(dec, outDir, log);
}

function runTool(args) {
  const cfg = {
    input: null, output: 'pup_extracted', decDir: '.',
    verbose: false, oracle: 'auto', selftest: false,
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-h' || a === '--help') { printUsage(); return 0; }
    else if (a === '-d') cfg.verbose = true;
    else if (a === '--selftest') cfg.selftest = true;
    else if (a === '--xor') cfg.oracle = 'xor';
    else if (a === '-i' || a === '-o') {
      if (i + 1 >= args.length) { console.error(`Option ${a} requires an argument`); printUsage(); return 2; }
      const val = args[++i];
      if (!val) { console.error(`Empty path for ${a}`); return 2; }
      if (a === '-i') cfg.input = val;
      else cfg.output = val.replace(/\/+$/, '') || '.';
    } else {
      console.error(`Unknown option: ${a}`);
      printUsage();
      return 2;
    }
  }

  if (cfg.selftest) return selftest(cfg.verbose ? console.log : () => {});
  if (!cfg.input) { console.error('Keine Eingabe: -i <pup|dec> fehlt'); printUsage(); return 2; }

  const log = cfg.verbose ? (m) => console.log(m) : (m) => { logs.push(m); };
  const logs = [];
  let input;
  try { input = fs.readFileSync(cfg.input); } catch (e) {
    console.error(`Failed to open ${cfg.input}: ${e.message}`);
    return 1;
  }

  try {
    if (u32(input, 0) === BLS_MAGIC) {
      /* voller PUP-Container */
      const bls = parseBls(input);
      log(`BLS header ok, ${bls.fileCount} entries`);
      const oracle = cfg.oracle === 'xor' ? createXorOracle() : createConsoleOracle(null);
      let rc = 0, ok = 0, failed = 0;
      for (const entry of bls.entries) {
        try {
          if (processEntry(input, entry, oracle, cfg.decDir, cfg.output, log) === 0) ok++;
          else { failed++; rc = 1; }
        } catch (e) {
          log(`Entry '${entry.name}' failed: ${e.message}`);
          failed++; rc = 1;
        }
      }
      log(`Finished: ${ok} entries ok, ${failed} with errors (rc=${rc})`);
      if (!cfg.verbose) logs.forEach((l) => console.log(l));
      return rc;
    }
    if (u32(input, 0) === PUP_MAGIC) {
      /* bereits entschluesselte innere PUP-Datei (.dec) */
      const base = path.basename(cfg.input).replace(/\.dec$/, '');
      const outDir = path.join(cfg.output, base || 'PS5UPDATE.PUP');
      log(`Unpacking ${cfg.input} -> ${outDir}`);
      const rc = extractPup(input, outDir, log);
      if (!cfg.verbose) logs.forEach((l) => console.log(l));
      return rc === 0 ? 0 : 1;
    }
    console.error(`Unbekanntes Eingabeformat (Magic ${u32(input, 0).toString(16)}) — SLB2 oder PUP erwartet`);
    return 1;
  } catch (e) {
    log(`Fehler: ${e.message}`);
    if (!cfg.verbose) logs.forEach((l) => console.log(l));
    return 1;
  }
}

function printUsage() {
  console.error('Usage: node breadjs.js [options]');
  console.error('  -i <path>    Input: safe.PS5UPDATE.PUP (BLS) oder <name>.dec (entschlüsselt)');
  console.error('  -o <dir>     Output root (default: pup_extracted)');
  console.error('  -d           Log ausgeben (verbose)');
  console.error('  --xor        XOR-Mock-Oracle für synthetische PUPs (Tests)');
  console.error('  --selftest   eingebauter Selbsttest (Mock-PUP, komplette Pipeline)');
  console.error('  -h           Hilfe');
}

/* ======================================================================
 * 8) Selbsttest — Port von tests/gen_mock_pup.py + run_mock_test.py
 * ====================================================================== */

function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function buildMockPup() {
  const rnd = mulberry32(1422);
  const randBytes = (n) => Buffer.from(Array.from({ length: n }, () => Math.floor(rnd() * 256)));
  const HDR = 0x20, SEG = 0x20, BLS = 0x400, X = 0x200, bs = 8192, KEY = 0x5a;
  const xr = (b) => { const o = Buffer.from(b); for (let i = 0; i < o.length; i++) o[i] ^= KEY; return o; };
  const pad16 = (b) => Buffer.concat([b, Buffer.alloc((16 - (b.length % 16)) % 16)]);

  const plan = [];
  const seg = (flags, data, uncomp, flags2, csize) => {
    if (uncomp === undefined && data) uncomp = data.length;
    if (csize === undefined) csize = data ? data.length : 0;
    plan.push({ flags, flags2: flags2 || 0, data, uncomp, csize });
  };

  /* 0: unkomprimiertes eula.xml */
  const data0 = Buffer.from('<eula>PS5 14.22</eula>\n'.repeat(40));
  seg(0x1 << 20, data0);

  /* 1: zlib kernel.bin (auf 16 gepaddet) */
  const data1 = Buffer.concat([
    Buffer.from('kernel self payload content '.repeat(4000)), randBytes(30000)]);
  const z1p = pad16(zlibDeflate(data1, 6));
  seg((0x5 << 20) | 0x8, z1p, data1.length);

  /* 2: Signatur (nur verify -> Loch im .dec) */
  seg(0xe0000000 | (0x999 << 20), randBytes(48));

  /* 3+4: blockbasiert PLAIN, Tabellen-Offsets 0 (sequenziell) */
  const data4 = randBytes(20000);
  const table4 = Buffer.concat([
    Buffer.alloc(32 * 3),
    Buffer.concat([0, 1, 2].map(() => {
      const b = Buffer.alloc(8); b.writeUInt32LE(0, 0); b.writeUInt32LE(bs, 4); return b;
    })),
  ]);
  seg(4 << 20 | 1, table4);
  seg((0x203 << 20) | 0x800 | (1 << 12), data4);

  /* 5+6: blockbasiert KOMPIMIERT, Offset-Modus, Maske 0x1ff */
  const blk0 = randBytes(bs);
  const blk1 = Buffer.from('compress me please! '.repeat(300));
  const zblk1 = zlibDeflate(blk1, 6);
  const pad1 = (0x200 - (zblk1.length % 0x200)) % 0x200;
  const blk1Stored = Buffer.concat([zblk1, Buffer.alloc(pad1)]);
  const blk2 = randBytes(3616);
  const offB0 = X, offB1 = X + bs, offB2 = X + bs + blk1Stored.length;
  const mkInfo = (o, s) => { const b = Buffer.alloc(8); b.writeUInt32LE(o, 0); b.writeUInt32LE(s, 4); return b; };
  const table6Raw = Buffer.concat([
    Buffer.alloc(32 * 3), mkInfo(offB0, bs), mkInfo(offB1, blk1Stored.length), mkInfo(offB2, blk2.length)]);
  const zt6p = pad16(zlibDeflate(table6Raw, 6));
  seg(6 << 20 | 1 | 0x8, zt6p, table6Raw.length);
  seg((0x16 << 20) | 0x808 | (1 << 12), null, bs * 2 + 3616, 1, offB2 + blk2.length);

  /* 7: Watermark (nur verify) */
  seg(0xf0000000 | (0x998 << 20), randBytes(16));

  /* 8: unbekannte ID */
  const data8 = Buffer.from('unknown id content'.repeat(100));
  seg(0x777 << 20, data8);

  /* 9: Geraete-ID, plain (ueberschreibt Segment 4) */
  const data9 = Buffer.from('device image'.repeat(200));
  seg(0x203 << 20, data9);

  const N = plan.length;
  let pos = HDR + N * SEG;
  for (const p of plan) { p.off = pos; pos += p.csize; }
  const totalInner = pos;

  /* erwartetes .dec */
  const dec = Buffer.alloc(totalInner);
  const hdr = Buffer.alloc(HDR);
  w32(hdr, 0, PUP_MAGIC);
  hdr.writeUInt16LE(HDR + N * SEG, 0x0c);
  w64(hdr, 0x10, totalInner);
  hdr.writeUInt16LE(N, 0x18);
  const segtab = Buffer.alloc(N * SEG);
  plan.forEach((p, i) => {
    const o = i * SEG;
    w32(segtab, o, p.flags); w32(segtab, o + 4, p.flags2);
    w64(segtab, o + 8, p.off); w64(segtab, o + 16, p.csize); w64(segtab, o + 24, p.uncomp);
  });
  hdr.copy(dec, 0); segtab.copy(dec, HDR);
  plan.forEach((p, i) => {
    if (i === 6) {
      blk0.copy(dec, p.off + offB0);
      blk1Stored.copy(dec, p.off + offB1);
      blk2.copy(dec, p.off + offB2);
    } else if (i === 2 || i === 7) {
      /* uebersprungen -> Loch */
    } else if (p.data) {
      p.data.copy(dec, p.off);
    }
  });

  /* verschluesseltes PUP */
  const pup = Buffer.alloc(totalInner);
  hdr.copy(pup, 0, 0, HDR + N * SEG);
  const xored = xr(Buffer.concat([hdr, segtab]).subarray(16));
  xored.copy(pup, 16);
  plan.forEach((p, i) => {
    if (i === 6) {
      pup.fill(0xee, p.off, p.off + X);
      xr(blk0).copy(pup, p.off + offB0);
      xr(blk1Stored).copy(pup, p.off + offB1);
      xr(blk2).copy(pup, p.off + offB2);
    } else if (i === 2 || i === 7) {
      if (p.data) p.data.copy(pup, p.off);
    } else if (p.data) {
      xr(p.data).copy(pup, p.off);
    }
  });

  /* BLS-Container */
  const bls = Buffer.alloc(BLS);
  w32(bls, 0, BLS_MAGIC); w32(bls, 4, 1); w32(bls, 8, 0); w32(bls, 12, 1); w32(bls, 16, 2);
  const e = Buffer.alloc(0x30);
  e.writeUInt32LE(2, 0); e.writeUInt32LE(totalInner, 4);
  e.write('PS5UPDATE1.PUP', 16, 'latin1');
  e.copy(bls, 0x20);

  const expected = {
    '1_eula.xml': data0,
    '5_kernel.bin': data1,
    'dev/515_ssd0.system_b': data9,
    '22_font.zip': Buffer.concat([blk0, blk1, Buffer.alloc(bs - blk1.length), blk2]),
    'unknown/1911.img': data8,
    'tables/4_for_515.img': table4,
    'tables/6_for_22.img': table6Raw,
  };

  return { pup: Buffer.concat([bls, pup]), expectedDec: dec, expectedFiles: expected };
}

/* --- Mock-SELF für den Selbsttest des Self-Pager-Ports ------------------
 * Struktur wie eine echte SELF: SELF-Header (0x20) + N Entries (0x20 je)
 * + ELF-Header (0x40) + Program-Header (0x38 je) + " verschlüsselte"
 * Segmentdaten (XOR) + PT_SCE_VERSION (Klartext) am Dateiende. */
function buildMockSelf() {
  const KEY = 0x77;
  const xr = (b) => { const o = Buffer.from(b); for (let i = 0; i < o.length; i++) o[i] ^= KEY; return o; };
  const numEntries = 3;
  const phnum = 4;
  const elfOff = 0x20 + numEntries * 0x20; /* 0x80 */
  const pat = (n, s) => Buffer.from(s.repeat(Math.ceil(n / s.length))).subarray(0, n);

  const segs = [
    { type: 1, flags: 5, offset: 0x200, vaddr: 0x4000, filesz: 0x1000, align: 0x4000,
      data: pat(0x1000, 'TEXT-SEGMENT-0 ') },
    { type: 1, flags: 4, offset: 0x1200, vaddr: 0x8000, filesz: 0x600, align: 0x4000,
      data: pat(0x600, 'RODATA-SEG-1!') },
    { type: 0x6fffff00 /* PT_SCE_COMMENT */, flags: 4, offset: 0x1800, vaddr: 0x9000,
      filesz: 0x40, align: 0x40, data: pat(0x40, 'comment-0123456789abcdef') },
  ];
  /* PT_SCE_VERSION: Rohdaten (Klartext) am DATEIENDE; p_offset muss
   * innerhalb der LOAD-Spannen liegen (wie im C: out_len zaehlt die Version
   * nicht mit — bei echten SELF ist filesz oft 0 oder sie liegt im LOAD-Bereich) */
  const version = { type: 0x6fffff01, flags: 4, offset: 0x1820, vaddr: 0, filesz: 0x20,
    align: 0x10, data: pat(0x20, 'version-klartext-am-ende!') };
  const outLen = 0x1840;      /* max(phdr-Tabelle, Segment-Enden) */
  const fileSize = 0x1860;    /* + 0x20 Version roh am Ende */

  /* SELF-Datei (segmente XOR-"verschluesselt", Version Klartext) */
  const self = Buffer.alloc(fileSize);
  w32(self, 0, 0xeef51454);                       /* PS5-SELF-Magic */
  self.writeUInt16LE(elfOff + 0x40 + phnum * 0x38, 0x0c); /* header_size */
  w64(self, 0x10, fileSize);
  self.writeUInt16LE(numEntries, 0x18);

  const eh = Buffer.alloc(0x40);
  eh.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  eh.writeUInt16LE(2, 0x10);                      /* e_type ET_EXEC */
  eh.writeUInt16LE(0x3e, 0x12);                   /* e_machine x86-64 */
  eh.writeUInt32LE(1, 0x14);                      /* e_version */
  w64(eh, 0x20, 0x40);                            /* e_phoff */
  eh.writeUInt16LE(0x38, 0x34);                   /* e_ehsize */
  eh.writeUInt16LE(0x38, 0x36);                   /* e_phentsize */
  eh.writeUInt16LE(phnum, 0x38);                  /* e_phnum */
  eh.copy(self, elfOff);

  const phdrBlock = Buffer.alloc(phnum * 0x38);
  const mkPhdr = (i, p) => {
    const o = i * 0x38;
    w32(phdrBlock, o, p.type); w32(phdrBlock, o + 4, p.flags);
    w64(phdrBlock, o + 8, p.offset); w64(phdrBlock, o + 0x10, p.vaddr);
    w64(phdrBlock, o + 0x18, p.vaddr); w64(phdrBlock, o + 0x20, p.filesz);
    w64(phdrBlock, o + 0x28, p.filesz); w64(phdrBlock, o + 0x30, p.align);
  };
  segs.forEach((p, i) => mkPhdr(i, p));
  mkPhdr(3, version);
  phdrBlock.copy(self, elfOff + 0x40);

  for (const p of segs) xr(p.data).copy(self, p.offset);
  version.data.copy(self, fileSize - version.filesz); /* Rohdaten am Dateiende (Klartext) */

  /* erwartete ELF-Ausgabe (Version ueberschreibt am p_offset, wie im C) */
  const expected = Buffer.alloc(outLen);
  eh.copy(expected, 0);
  phdrBlock.copy(expected, 0x40);
  for (const p of segs) p.data.copy(expected, p.offset);
  version.data.copy(expected, version.offset);

  /* Segment-Info für den Mock-Sys (Offset-Berechnung prüfen) */
  const segsInfo = segs.map((p) => ({
    offset: p.offset, filesz: p.filesz,
    alignedVaddr: p.vaddr & ~(p.align - 1),
  }));

  return { self, expected, segsInfo, key: KEY };
}

/* Mock-Sys: simuliert Konsole (Pager-Swap, mmap, mlock) für den Selbsttest */
function createMockSelfSys(selfBuf, key, segsInfo) {
  const pagerTabAddr = 0xffffffff80ef0000n + 0xe13e00n; /* 14.22: DATA_BASE + 0xE13E00 */
  const VNODE = 0xdeadbeef00000002n;
  const SELFOPS = 0xcafebabe00000007n;
  const mem = new Map();
  let tmp = null;
  const st = { swapped: false, errors: [] };

  return {
    fw: 0x1422,
    dataBase: 0xffffffff80ef0000n,
    errors: st.errors,
    kernelRead64(addr) {
      if (addr === pagerTabAddr + 16n) return st.swapped ? SELFOPS : VNODE; /* pagertab[2] */
      if (addr === pagerTabAddr + 56n) return SELFOPS;                       /* pagertab[7] */
      st.errors.push('kernelRead64: unerwartete Adresse ' + addr.toString(16));
      return 0n;
    },
    kernelWrite64(addr, val) {
      if (addr === pagerTabAddr + 16n) { st.swapped = (val === SELFOPS); return 0; }
      st.errors.push('kernelWrite64: unerwartete Adresse ' + addr.toString(16));
      return -1;
    },
    mmap(fd, len, offset, align) {
      if (!st.swapped) { st.errors.push('mmap ohne Pager-Swap!'); return null; }
      const index = Number(offset >> 32n);
      const info = segsInfo[index];
      if (!info) { st.errors.push('mmap: unbekannter Segment-Index ' + index); return null; }
      /* erwarteter Offset: (Index << 32) | Superpage-Anteil der aligned vaddr */
      const exp = (BigInt(index) << 32n) | BigInt(info.alignedVaddr & (SELF_SUPERPAGE_SIZE - 1));
      if (offset !== exp) st.errors.push(`mmap: Offset falsch: ${offset.toString(16)} != ${exp.toString(16)}`);
      if (Number(len) !== info.filesz) st.errors.push(`mmap: len ${len} != filesz ${info.filesz}`);
      const seg = selfBuf.subarray(info.offset, info.offset + info.filesz);
      const dec = Buffer.from(seg);
      for (let i = 0; i < dec.length; i++) dec[i] ^= key;
      const addr = 0x200000000n + BigInt(index) * 0x400000n;
      mem.set(addr, dec);
      return addr;
    },
    mlock(addr, len) { return mem.has(addr) ? 0 : -1; },
    munmap(addr, len) { mem.delete(addr); return 0; },
    readMem(addr, len) {
      const b = mem.get(addr);
      return b && b.length === Number(len) ? b : null;
    },
    openTmp(buf) { tmp = { buf: Buffer.from(buf) }; return 1; },
    pread(fd, len, off) { return Buffer.from(tmp.buf.subarray(off, off + len)); },
    fileSize(fd) { return tmp.buf.length; },
    close(fd) { return 0; },
    unlink(name) { return 0; },
  };
}

function selftest(log) {
  const { pup, expectedDec, expectedFiles } = buildMockPup();
  let checks = 0, fails = 0;
  const ok = (name, cond) => {
    checks++;
    if (!cond) { fails++; log(`  FAIL ${name}`); }
    else log(`  ok   ${name}`);
  };

  log('selftest: erzeuge Mock-PUP (Port von gen_mock_pup.py) ...');

  /* komplette Pipeline: BLS -> xor-Oracle-Decrypt -> Extraktion */
  const tmp = fs.mkdtempSync(path.join(require('os').tmpdir(), 'breadjs-'));
  try {
    const bls = parseBls(pup);
    ok('BLS header (1 Eintrag, PS5UPDATE1.PUP)',
      bls.fileCount === 1 && bls.entries[0].name === 'PS5UPDATE1.PUP' && bls.entries[0].blockOffset === 2);

    const oracle = createXorOracle(0x5a);
    const entry = bls.entries[0];
    const reader = new PupReader(pup, entry.blockOffset * 512);
    const dec = decryptPupData(reader, oracle, 1, () => {});
    ok('.dec byte-identisch mit Erwartung', dec.equals(expectedDec));

    const outDir = path.join(tmp, 'PS5UPDATE1.PUP');
    const rc = extractPup(dec, outDir, () => {});
    ok('Extraktion rc=0', rc === 0);

    /* exakte Dateimenge: keine zusaetzlichen, keine fehlenden Dateien */
    const found = [];
    (function walk(d) {
      for (const f of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, f.name);
        if (f.isDirectory()) walk(p);
        else found.push(path.relative(outDir, p).split(path.sep).join('/'));
      }
    })(outDir);
    const want = Object.keys(expectedFiles).sort();
    ok(`Dateimenge exakt (${want.length} Dateien, keine Extra-Dateien)`,
      JSON.stringify(found.sort()) === JSON.stringify(want));

    for (const [rel, wantBuf] of Object.entries(expectedFiles)) {
      const p = path.join(outDir, rel);
      let got = null;
      try { got = fs.readFileSync(p); } catch (_) {}
      ok(`Datei ${rel} (${wantBuf.length} B) byte-identisch`, got !== null && got.equals(wantBuf));
    }
  } finally {
    try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {}
  }

  /* --- Self-Pager-Port (Port von self_decrypt.h) mit Mock-Sys --- */
  log('selftest: SELF-Pager (Port von self_decrypt.h, Mock-Konsole) ...');
  {
    const { self, expected, segsInfo, key } = buildMockSelf();
    const sys = createMockSelfSys(self, key, segsInfo);
    const pager = createSelfPager(sys, () => {});

    const elf = pager.decryptBuffer(self);
    ok('SELF -> ELF byte-identisch (Header + Segmente + Version)', elf !== null && elf.equals(expected));
    ok('Mock-Sys ohne Sequenzfehler (Pager-Swap/Restore, Offsets)', sys.errors.length === 0);

    /* kein SELF -> null */
    ok('kein-SELF-Eingabe wird abgelehnt', pager.decryptBuffer(Buffer.from('nope'.repeat(16))) === null);

    /* pagerTab-Adresse: DATA_BASE + 0xE13E00 = 0xffffffff81d03e00 (14.22, wie dokumentiert) */
    const sys2 = createMockSelfSys(self, key, segsInfo);
    const pager2 = createSelfPager(sys2, () => {});
    pager2.decryptBuffer(self);
    ok('Pager-Swap zurueckgesetzt (pagertab[2] = vnodepagerops)', sys2.errors.length === 0);
  }

  /* Inflate-Vektoren, falls vorhanden (big_*.zlib / *.out wie im ps5sdk) */
  const vecDir = path.join(__dirname, 'vectors');
  if (fs.existsSync(vecDir)) {
    for (const f of fs.readdirSync(vecDir).filter((x) => x.endsWith('.zlib'))) {
      const z = fs.readFileSync(path.join(vecDir, f));
      const o = fs.readFileSync(path.join(vecDir, f.replace(/\.zlib$/, '.out')));
      const r = inflateToBuf(z, o.length);
      ok(`inflate ${f} (${o.length} B)`, r !== null && r.equals(o));
    }
  }

  log(`selftest: ${checks - fails}/${checks} Checks bestanden`);
  return fails === 0 ? 0 : 1;
}

/* ======================================================================
 * Start
 * ====================================================================== */

if (require.main === module) {
  process.exit(runTool(process.argv.slice(2)));
}

module.exports = {
  inflateToBuf,
  parseBls,
  parsePupHeader,
  buildTableOwner,
  extractPup,
  extractSegment,
  decryptPupData,
  createConsoleOracle,
  createXorOracle,
  createSelfPager,
  buildMockPup,
  buildMockSelf,
  createMockSelfSys,
  selftest,
  FILE_NAMES,
  DEVICE_NAMES,
  SELF_PAGER_TABS,
};
