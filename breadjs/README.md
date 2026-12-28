# breadjs — PS5 14.22 PUP decrypt + unpack (JavaScript)

**1:1-Port von [`pup_tool.c`](../pup_tool.c) + [`inflate.h`](../inflate.h)** aus
[ps5-1422-pup-decrypt-unpack](https://github.com/skydoy/ps5-1422-pup-decrypt-unpack)
— gleiche Logik, gleiche CLI, gleiche Ausgabestruktur (`dev/`, `tables/`,
`unknown/`, `<id>_<name>`), gleiche Exit-Codes (0 ok / 1 Fehler / 2 Usage).

Eine Datei, keine Abhängigkeiten (nur Node.js ≥ 14; `zlib` wird ausschließlich
für den Mock-Generator im Selbsttest benutzt, **nicht** fürs Entpacken — das
Inflate ist der eigene Port).

## Teststatus (28.12.2026)

| Test | Ergebnis |
|---|---|
| `node breadjs.js --selftest` (Mock-PUP + **SELF-Pager-Port**) | **15/15** |
| Inflate gegen die C-Testvektoren (`big_/mix_/rand_/rep_/small_/empty_*.zlib`) | **42/42** (byte-identisch, 15,7 MB) |
| CLI End-to-End (volles PUP mit `--xor` + `.dec`-Direkteingabe) | **15/15** |

Der Selbsttest ist der JS-Port von [`tests/gen_mock_pup.py`](../tests/gen_mock_pup.py):
Mock-PUP (BLS + 10 Segmente: plain, zlib, blockbasiert plain/komprimiert,
Offset-Modus, Maske 0x1ff, Verify-only, unbekannte ID, Geräte-ID) →
BLS-Parsing → Oracle-Entschlüsselung → `.dec` byte-identisch →
Extraktion → alle 7 Dateien byte-identisch, exakte Dateimenge.
**Neu:** Mock-SELF + Mock-Konsole (Pager-Swap/Restore, Superpage-Offsets,
mlock-Simulation) → Port des Kernel-Self-Pagers byte-identisch getestet.

## Verwendung

```bash
# entschlüsselte innere PUP-Datei entpacken (PC):
node breadjs.js -i PS5UPDATE1.PUP.dec -o pup_extracted

# volles PUP (BLS) — Entschlüsselung braucht die Konsole,
# auf dem PC daher nur mit Mock-Oracle für synthetische PUPs:
node breadjs.js -i safe.PS5UPDATE.PUP --xor -o pup_extracted

# eingebauter Selbsttest:
node breadjs.js --selftest

# Optionen: -i <path>  -o <dir>  -d (verbose)  --xor  --selftest  -h
```

## Was läuft wo

| Teil | PC (Node) | Konsole |
|---|---|---|
| BLS-Container parsen (SLB2, Einträge, `block_offset * 512`) | ✅ | ✅ |
| **Entschlüsselung** (Schicht 1, `/dev/pup_update0`-Oracle) | ❌ → `.dec`-Eingabe nutzen | ✅ via Oracle (ioctl) |
| **Entpacken** (zlib-Segmente, Blocktabellen, ID-Namen) | ✅ | ✅ |
| **SELF-Entschlüsselung** (Schicht 3, Kernel-Self-Pager) | ✅ Logik (Mock-getestet) | ✅ via `createSelfPager(sys)` |
| kernel.bin (2. Verschlüsselungsschicht) | ❌ statisch unmöglich (Keys in der Boot-Chain) | ❌ statisch unmöglich → Live-Dump (siehe `ps5-14.23-kernel-rw`) |

## SELF-Entschlüsselung: `createSelfPager(sys)`

Port von [`self_decrypt.h`](../self_decrypt.h) (Methode wie
idlesauce/ps5-self-pager, ps5-payload-dev/ftpsrv): `pagertab[2]`
(vnodepagerops) für einen `mmap()`-Aufruf auf `pagertab[7]` (selfpagerops)
umbiegen — der Kernel entschlüsselt die SELF-Segmente beim Seitenfehler
(`mlock`). Alle 73 Pager-Tabellen-Offsets (FW 1.00–14.23) sind enthalten;
14.22/14.23: `DATA_BASE + 0xE13E00`.

`sys`-Interface (an die Native-Syscall-Schicht der Kette ankoppeln, z. B.
elnino `native/call.js`):

```js
const pager = createSelfPager({
  fw: 0x1422,                            // kernel fw >> 16
  dataBase: 0xffffffff80ef0000n,         // KERNEL_ADDRESS_DATA_BASE
  kernelRead64(addr) /* -> BigInt */,    // kernel_copyout (8 B)
  kernelWrite64(addr, val),              // kernel_copyin  (8 B, Pager-Swap)
  mmap(fd, len, offset, align),          // PROT_READ | MAP_PRIVATE | MAP_ALIGNED
  mlock(addr, len), munmap(addr, len),
  readMem(addr, len),                    // gemappte Region lesen
  pread(fd, len, off), fileSize(fd),
  openTmp(buffer, name), close(fd), unlink(name),   // /data (mmap-fähig)
});
const elf = pager.decryptBuffer(selfFileBuffer);    // -> ELF-Buffer | null
```

Integration: `extractPup(dec, outDir, log, { selfPager: pager })` schreibt
extrahierte SELF-Dateien zusätzlich als `<datei>.elf`.

Hinweis zu `PT_SCE_VERSION`: wie im C zählt die Version nicht zur
Ausgabegröße — `p_offset + p_filesz` muss in den LOAD-Spannen liegen (bei
echten SELFs meist erfüllt, beim WebKit-SELF sogar `filesz 0`).

## Das Decrypt-Oracle (Schnittstelle zur Kette)

`createConsoleOracle(sys)` koppelt die Ioctl-Aufrufe an eine
Syscall-Schicht (`sys.ioctl/open/read/write/lseek`) — z. B. die Native-Layer
der WebKit-Kette (elnino `native/call.js`). Alle Nummern und Argument-Layouts
sind implementiert (wie `encryptsrv_args.h`):

| Ioctl | Funktion | Argumente (64-Bit) |
|---|---|---|
| `0xC0104401` | `encsrv_verify_blsheader` | `ptr, length, unknown` |
| `0xC0184402` | `encsrv_decrypt_header` | `ptr, length, type` (`translate_type`) |
| `0xC0184403` | `encsrv_verify_segment` (additional) | `u16 index, ptr, length` |
| `0xC0184404` | `encsrv_verify_segment` | `u16 index, ptr, length` |
| `0xC0184405` | `encsrv_decrypt_segment` | `u16 index, ptr, length` |
| `0xC0284406` | `encsrv_decrypt_segment_block` | `u16 entry, u16 block, blk_ptr, blk_len, tbl_ptr, tbl_len` |

Für Tests: `createXorOracle(key)` (XOR 0x5A, erste 16 Header-Bytes bleiben
Klartext — wie beim echten Gerät).

## Modul-API

```js
const breadjs = require('./breadjs.js');
breadjs.inflateToBuf(zlibBuf, outLen);     // Buffer | null  (Port von inflate.h)
breadjs.parseBls(buf);                     // { fileCount, entries }
breadjs.parsePupHeader(dec);               // { headerSize, fileSize, segments }
breadjs.buildTableOwner(segs);             // Int32Array (Tabellen-Zuordnung)
breadjs.decryptPupData(reader, oracle, type, log);  // -> .dec Buffer
breadjs.extractPup(dec, outDir, log, { selfPager }); // -> Dateien + SELF-Pass
breadjs.extractSegment(dec, segs, index, outPath, log);
breadjs.createSelfPager(sys, log);         // Port von self_decrypt.h
breadjs.createConsoleOracle(sys);          // Konsole (ioctl)
breadjs.createXorOracle(key);              // Mock
breadjs.buildMockPup();                    // Selbsttest-Daten (PUP)
breadjs.buildMockSelf();                   // Selbsttest-Daten (SELF)
breadjs.SELF_PAGER_TABS;                   // 73 Offsets (FW 1.00–14.23)
```

## Mapping zum C-Original

| C (`pup_tool.c`) | JS (`breadjs.js`) |
|---|---|
| `pup_inflate` (inflate.h) | `inflateToBuf` + `huftBuild`/`huftDecode` |
| `bls_header`/`pup_header`/`pup_segment`/`pup_block_info` | `parseBls`/`parsePupHeader` |
| `file_name_for_id`/`device_name_for_id`/`prepare_out_name` | `FILE_NAMES`/`DEVICE_NAMES`/`prepareOutName` |
| `encsrv_*` (ioctl-Oracle) | `createConsoleOracle`/`createXorOracle` |
| `decrypt_pup_data`/`decrypt_segment`/`decrypt_segment_blocks` | `decryptPupData`/`decryptSegment`/`decryptSegmentBlocks` |
| `extract_pup`/`extract_segment` | `extractPup`/`extractSegment` |
| `self_decrypt.h` (Self-Pager, `g_self_pager_tabs`) | `createSelfPager` + `SELF_PAGER_TABS` |
| `process_entry`/`main`/`parse_args` | `processEntry`/`runTool` |
| `tests/gen_mock_pup.py` | `buildMockPup` (+ `--selftest`) |

Bekannte JS-Falle, die beim Port gefixt wurde: `flags & 0xF0000000` ist in
JavaScript wegen 32-Bit-Vorzeichen nie `=== 0xE0000000` — deshalb
`flags >>> 28` (oberes Nibble). Der Selbsttest deckt genau diesen Fall
(Verify-only-Segmente 0xE…/0xF…).

## Lizenz / Nutzung

Wie das Hauptprojekt (GPL-3.0). Keine Sony-Binaries, keine Keys.
Nur auf eigener Konsole / zu Forschungszwecken.
