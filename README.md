![PS5 14.22 PUP decrypt + unpack](assets/banner.svg)

![firmware 14.22](https://img.shields.io/badge/firmware-14.22-21d9f3?style=for-the-badge&labelColor=070b16)
![single payload](https://img.shields.io/badge/payload-single-ff2d91?style=for-the-badge&labelColor=070b16)
![decrypt + unpack](https://img.shields.io/badge/decrypt-%2B%20unpack-21d9f3?style=for-the-badge&labelColor=070b16)
![USB output](https://img.shields.io/badge/output-USB-ff2d91?style=for-the-badge&labelColor=070b16)

# PS5 14.22 – PUP Decrypt + Unpack (Single Payload)

**By KernelKatio88 & team**
([KernelKatio88](https://github.com/Kernelkatio88) · skydoy · OVERDRIVE)

A single source tree for PlayStation 5 firmware **14.22** with **two payloads**:

- **`pup1422_decrypt_unpack.elf`** – decrypts a PUP, unpacks all components and
  decrypts the embedded SELF files directly in the same process (full payload).
- **`kernel1422_decrypt.elf`** – slim **kernel-only payload**
  (`-DKERNEL_ONLY=1`): decrypts only the `kernel.bin` segment (ID 5) straight
  from the PUP and decrypts its SELF layer to `kernel.bin.elf` – no `.dec`
  intermediate file, no other PUP components. See
  [Kernel-only payload](#kernel-only-payload).

The full payload follows the same three steps as the combined reference tools,
with no separate PC tool and no keys in the payload:

1. **Decrypt** – like
   [zecoxao/ps5-pup-decrypt](https://github.com/zecoxao/ps5-pup-decrypt):
   the console itself decrypts via `/dev/pup_update0` (ioctl oracle; the AES
   keys stay in the security processor / in the PS5's hardware key slots).
2. **Unpack** – like
   [zecoxao/ps5-pup-unpacker](https://github.com/zecoxao/ps5-pup-unpacker):
   zlib segments, block tables and ID-based filenames. Own streaming inflate
   (`inflate.h`, RFC 1950/1951), because the SDK does not export zlib.
3. **SELF decrypt** – the extracted firmware files are SELF files (ELF structure
   in plaintext, segment data AES-encrypted with hardware-bound keys). The
   payload maps every SELF segment through the **kernel self-pager** (`pagertab`
   swap, same method as idlesauce/ps5-self-pager, EchoStretch/ps5-app-dumper and
   ps5-payload-dev/ftpsrv) and writes the plaintext ELF next to it as
   `<file>.elf`. The keys never leave the security processor.

## Contents

- [On-console flow](#on-console-flow)
- [Kernel-only payload](#kernel-only-payload)
- [SELF decryption](#self-decryption)
- [Preparation](#preparation)
- [Build & send](#build--send)
- [Output on the USB stick](#output-on-the-usb-stick)
- [Configuration](#configuration)
- [Verification](#verification)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Credits](#credits)
- [License](#license)

Project page: **https://skydoy.github.io/ps5-1422-pup-decrypt-unpack/** ·
Downloads: **[Releases](https://github.com/skydoy/ps5-1422-pup-decrypt-unpack/releases/latest)**

## On-console flow

- Read the BLS header (`0x400` bytes, magic `0x32424C53`) from `INPUT_PUP` and
  verify it with `encsrv_verify_blsheader` (`0xC0104401`)
- For each BLS entry (`PS5UPDATE1.PUP` / `PS5UPDATE2.PUP`; `PROSPEROUPDATE1.PUP`
  / `PROSPEROUPDATE2.PUP` are accepted as aliases; start = `block_offset * 512`):
  - decrypt the inner PUP header (`0xC0184402`, `translate_type`)
  - `verify_segments` for `0xE0000000` and `0xF0000000` segments
    (`0xC0184403` / `0xC0184404`)
  - decrypt segments (`0xC0184405`) or block-wise via tables (`0xC0284406`),
    buffer `aligned_alloc(0x4000, ...)`
  - output: `/mnt/usb0/<entryname>.dec`
- Immediately afterwards `extract_pup()` runs on the `.dec` file:
  - magic `0xEEF51454`, `segment_count` from `0x20`, `pup_segment` (0x20 bytes)
  - inflate zlib segments (`flags & 8`), block tables (`flags & 0x800`:
    `32 * blockCount` + `pup_block_info{offset,size}` per block),
    `blockSize = 1 << (((flags & 0xF000) >> 12) + 12)`,
    `mask = (flags2 & 1) ? 0x1ff : 0xf`
  - skip `0xE0000000` / `0xF0000000`
  - ID → filename as in `PUP.cpp` (`eula.xml`, `kernel.bin`, `titania.bls`,
    `/dev/ssd0.system_b`, …), `unknown/<ID>.img`,
    `tables/<ID>_for_<ownerID>.img`
  - after each extracted file: if it starts with the SELF magic (`0xEEF51454`
    PS5 / `0x1D3D154F` PS4), decrypt it (see [SELF decryption](#self-decryption))
- Privileges: the payload raises its own `ucred` authid/caps
  (`kernel_set_ucred_authid` / `kernel_set_ucred_caps`) until `/dev/pup_update0`
  opens (candidates see the code; on an etaHEN test console
  `0x4801000000000013` worked). An additionally running kstuff-ng does not
  hurt.

## Kernel-only payload

`kernel1422_decrypt.elf` is built from the same `pup_tool.c` with
`-DKERNEL_ONLY=1` (`kernel_only.h`, `make kernel`). It is meant for extracting
only the kernel of the 14.22 PUP without writing the multi-GB `.dec` file or
every other component:

1. Reads and verifies the BLS header exactly like the full payload
   (`encsrv_verify_blsheader`).
2. Decrypts the inner PUP header via `/dev/pup_update0` and verifies the
   `0xE0000000` / `0xF0000000` segments (`encsrv_verify_segment`).
3. Locates the non-table segment with **ID 5 (`kernel.bin`)** – a block table
   that happens to carry the same ID is skipped via `flags & 1`, and BLS
   entries without ID 5 are skipped (the payload only fails if no entry
   provides `kernel.bin`).
4. Decrypts and inflates **only that segment in a fused pass** (no `.dec`
   intermediate): handles stored, zlib, and block-based segments, including
   raw blocks, compressed/uncompressed block tables, `flags2` masks `0xf` /
   `0x1ff`, and compressed tables (`flags & 8`).
5. Verifies the extracted file size against the PUP segment table and removes
   a partial `kernel.bin` on error.
6. Runs the same SELF pass as the full payload (kernel self-pager, see
   [SELF decryption](#self-decryption)) and checks the result starts with the
   ELF magic before reporting success. If `kernel.bin` is not a SELF, the
   extracted file is kept and no `.elf` is written.

Output tree (no `PS5UPDATE*.PUP.dec` file is created):

```
/mnt/usb0/pup_kernel/PS5UPDATE1.PUP/
  ├── kernel.bin       # decrypted PUP segment (SELF, encrypted segments)
  └── kernel.bin.elf   # SELF-decrypted normal ELF
/mnt/usb0/pup1422.log  # same log (also /data/pup1422.log + klog)
```

Send it the same way as the full payload, e.g.
`socat -t 0 -TCP:<PS5-IP>:9021 < kernel1422_decrypt.elf` or
`make test-kernel PS5_HOST=<PS5-IP>`. It needs the same entry point /
privileges (`etaHEN`/`elfldr` with kernel patches, `/dev/pup_update0` and the
14.22 self-pager table).

**Test status:** The kernel-only flow is verified against synthetic PUP
fixtures on the host (all plain/zlib/block/table layouts above, table-ID
collision, multi-entry BLS skipping, non-SELF handling, and missing-ELF
detection) and builds with `-Wall -Werror` against the PS5 payload SDK. A run
on real PS5 14.22 hardware is still pending.

## SELF decryption

After the PUP layer, the individual files (`kernel.bin`, `updatemode.self`,
`*_sec_ldr_*.bin`, …) are **SELF** (Signed ELF): ELF header and program headers
are plaintext, but the segment data is AES-encrypted with keys held by the
console's security processor. They cannot be decrypted on a PC without those
keys – but the console's kernel can do it for us:

1. In the kernel's `pagertab` array, `pagertab[2]` (`OBJT_VNODE`) normally
   points to `vnodepagerops`. For the duration of one `mmap()` call it is
   swapped to `selfpagerops` (`pagertab[7]`). This is the mechanism of
   [idlesauce/ps5-self-pager](https://github.com/idlesauce/ps5-self-pager)
   (also used by [EchoStretch/ps5-app-dumper](https://github.com/EchoStretch/ps5-app-dumper)
   and [ps5-payload-dev/ftpsrv](https://github.com/ps5-payload-dev/ftpsrv)).
2. Each SELF segment is mapped with `mmap()` – the offset carries the segment
   index in the upper 32 bits and (for FW ≥ 9.00) the superpage part of the
   aligned virtual address in the lower 32 bits (`MAP_PRIVATE | MAP_ALIGNED(p_align)`).
3. `mlock()` forces the page faults; on each fault the kernel's self-pager
   decrypts the page with the hardware-bound key.
4. The plaintext segments are assembled into a normal ELF (plus the
   `PT_SCE_VERSION` segment from the end of the file) and written as
   `<original file>.elf`.

The pager table address is firmware-specific (`KERNEL_ADDRESS_DATA_BASE + offset`):

| Firmware | Offset | Verification |
|---|---|---|
| 13.60 | `0xE03910` | verified in the 13.60 kernel dump: `pagertab` @ `0xffffffff81cd3910`, `DATA_BASE` = `0xffffffff80ed0000`; `[5] == [8]`, `[7] = selfpagerops` |
| 14.00, 14.10, 14.20, **14.22**, 14.23 | `0xE13E00` | derived from the 14.22 kernel dump: `pagertab` @ `0xffffffff81d03e00`, `DATA_BASE` = `0xffffffff80ef0000`; identical to the table in `ps5-payload-dev/ftpsrv` |
| other firmwares | see `g_self_pager_tabs[]` in `self_decrypt.h` (from ftpsrv / ps5-app-dumper) |

Notes:
- The SELF file is copied to `/data/pup1422_self_tmp.self` first, because the USB
  file system (exFAT/FAT32) usually does not support `mmap()`; the temporary file
  is removed afterwards.
- The original encrypted file stays untouched; only `<file>.elf` is added.

Full analysis (all layers, what is still encrypted, tools and references):
[`SELF_DECRYPTION.md`](SELF_DECRYPTION.md).

## Preparation

USB stick, root directory:

```
/mnt/usb0/safe.PS5UPDATE.PUP     # 14.22 PUP, e.g. from Sony's UpdateList.xml – verify SHA-256!
```

Recommended: format the USB stick as **exFAT or FAT32**.

## Build & send

```bash
wget https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
sudo unzip -d /opt ps5-payload-sdk.zip
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
export PS5_HOST=<PS5-IP>    # e.g. 192.168.0.21
export PS5_PORT=9021        # elfldr / etaHEN

make             # builds pup1422_decrypt_unpack.elf + kernel1422_decrypt.elf
make kernel      # builds only kernel1422_decrypt.elf (kernel-only payload)

make test          # send full payload
# or: socat -t 0 -TCP:$PS5_HOST:$PS5_PORT < pup1422_decrypt_unpack.elf

make test-kernel   # send kernel-only payload
# or: socat -t 0 -TCP:$PS5_HOST:$PS5_PORT < kernel1422_decrypt.elf
```

Both prebuilt ELFs are included in the repo:

- `pup1422_decrypt_unpack.elf` (full payload)
- `kernel1422_decrypt.elf` (kernel-only payload)

Both are built with LLVM 21 + ps5-payload-sdk v0.50, `-Wall -Werror`, no
warnings.

The Makefile defaults are `PS5_HOST=ps5` and `PS5_PORT=9021`; override them as
shown above or pass them on the command line (`make test PS5_HOST=192.168.0.21`).

## Output on the USB stick

```
/mnt/usb0/PS5UPDATE1.PUP.dec            # decrypted PUP (intermediate file)
/mnt/usb0/PS5UPDATE2.PUP.dec            # only for a recovery PUP
/mnt/usb0/pup_extracted/PS5UPDATE1.PUP/ # extracted individual files
  ├── 1_eula.xml
  ├── 5_kernel.bin                      # SELF (encrypted segments, original)
  ├── 5_kernel.bin.elf                  # SELF decrypted -> normal ELF (new)
  ├── 11_titania.bls
  ├── tables/…_for_….img
  ├── dev/515_ssd0.system_b
  ├── unknown/<ID>.img
  └── …
/mnt/usb0/pup1422.log                   # full log (also /data/pup1422.log)
```

`KEEP_DEC 0` in `pup_tool.c` deletes the `.dec` file after a successful
extraction (default is `KEEP_DEC 1`, i.e. the `.dec` is kept).

With `kernel1422_decrypt.elf` (kernel-only payload) only these files are
created:

```
/mnt/usb0/pup_kernel/PS5UPDATE1.PUP/
  ├── kernel.bin                      # decrypted PUP segment (still SELF)
  └── kernel.bin.elf                  # SELF-decrypted -> normal ELF (new)
/mnt/usb0/pup_kernel/PS5UPDATE2.PUP/  # only for a recovery PUP
/mnt/usb0/pup1422.log                 # full log (also /data/pup1422.log)
```

No `PS5UPDATE*.PUP.dec` intermediate and no other extracted components are
written in kernel-only mode.

## Configuration

All paths and flags are `#ifndef`-guarded and can be overridden at build time:

| Define | Default | Meaning |
|---|---|---|
| `INPUT_PUP` | `/mnt/usb0/safe.PS5UPDATE.PUP` | input PUP on the USB stick |
| `OUTPUT_ROOT` | `/mnt/usb0/pup_extracted` | extraction directory (full payload) |
| `KERNEL_OUT_DIR` | `/mnt/usb0/pup_kernel` | output directory (kernel-only payload): `<entry>/kernel.bin` + `.elf` |
| `KERNEL_ONLY` | `0` | `1` = kernel-only mode (set automatically by `make kernel` / `kernel1422_decrypt.elf`) |
| `LOG_PATH_USB` | `/mnt/usb0/pup1422.log` | log on the USB stick |
| `LOG_PATH_DATA` | `/data/pup1422.log` | copy of the log on internal storage |
| `PUP_DEVICE` | `/dev/pup_update0` | decryption oracle device |
| `DEC_DIR` | `/mnt/usb0` | location of the `.dec` intermediate file |
| `KEEP_DEC` | `1` | `0` = delete the `.dec` after successful extraction |
| `DECRYPT_SELF` | `1` | `1` = decrypt extracted SELF files via the kernel self-pager to `<file>.elf`, `0` = off |
| `SELF_TMP_PATH` | `/data/pup1422_self_tmp.self` | temporary copy on internal storage (needed because USB file systems usually do not support `mmap()`) |

Example:

```bash
make CFLAGS="-Wall -Werror -g -DKEEP_DEC=0"
# kernel-only with a custom output directory (KERNEL_ONLY=1 is appended):
make kernel CFLAGS='-Wall -Werror -g -DKERNEL_OUT_DIR=\"/mnt/usb0/my_kernel\"'
```

### Command-line options (runtime)

Both payloads also accept optional arguments; without arguments the
compile-time defaults from the table above are used:

| Option | Meaning |
|---|---|
| `-i <path>` | input PUP file (default: `INPUT_PUP`) |
| `-o <dir>` | output directory (default: `OUTPUT_ROOT`; for the kernel-only payload `KERNEL_OUT_DIR`) |
| `-d` | also print all log messages to `stderr` (verbose) |
| `-h`, `--help` | print usage and exit (exit code 0) |

Unknown options or a missing value print the usage and exit with code 2.

```bash
./pup1422_decrypt_unpack.elf -i /mnt/usb0/safe.PS5UPDATE.PUP -o /mnt/usb0/out -d
```

`make test` / `elfldr` start the ELF without arguments, so the defaults apply
there. `KERNEL_ONLY`, `KEEP_DEC` and `DECRYPT_SELF` remain compile-time switches.

## Verification

The prebuilt ELFs in this repository are:

```
pup1422_decrypt_unpack.elf
SHA-256  C70E16820A948C95EA44325686C5ADEF7549887F546B82AF7B5F8C65ABA42DB4

kernel1422_decrypt.elf
SHA-256  5633AD90694297CEF159D56F32FD97E3A843546F77335020297B8491D37165DA
```

`SHA256SUMS.txt` lists the checksums of the release files. Verify a download
before sending it to your console:

```bash
sha256sum -c SHA256SUMS.txt
```

CI builds the sources in this repository with `-Wall -Werror` using the latest
[ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) on every push, so the
build instructions above are checked continuously.

### PC-side tests (Windows, MSVC)

The `tests/` folder contains host-side harnesses with a small POSIX shim:

- `tests/test_inflate.c` – `inflate.h` against a `.zlib` + expected `.out` pair
- `tests/test_extract.c` – `extract_pup()` on an existing `.dec` file
- `tests/test_decrypt.c` – mock `/dev/pup_update0` oracle (XOR `0x5A`) for the
  full decrypt + extract pipeline
- `tests/gen_mock_pup.py` – generates the synthetic PUP fixture (plain, zlib,
  block tables, device IDs, duplicate IDs, holes)

```bat
compile_test.bat                  rem builds both PS5 ELFs (native clang or WSL + make)
compile_test_extract.bat          rem builds tests\bin\*.exe with MSVC
python tests\run_mock_test.py     rem end-to-end mock test, byte-exact compare
```

## Troubleshooting

| Symptom (in `pup1422.log`) | Cause / fix |
|---|---|
| `No authid could open /dev/pup_update0` | The payload could not raise its privileges. Make sure the ELF is loaded through etaHEN / elfldr with kernel patches (kstuff-ng) active, then run it again. The log lists every authid candidate and its `open()` result. |
| `Failed to open /mnt/usb0/safe.PS5UPDATE.PUP` | The USB stick is not mounted at `/mnt/usb0` or the file name/location is wrong. Use a FAT32 or exFAT stick and put the PUP in the root directory as `safe.PS5UPDATE.PUP`. |
| `Invalid BLS header magic` | The file is not a PS5 PUP (or it is truncated/corrupted). Use the complete official 14.22 PUP and verify its SHA-256 against Sony's `UpdateList.xml`. |
| `Invalid BLS entry count` / `Unknown BLS entry name` | The PUP is not a PS5 system update (for example a game patch or a network PUP). Only `PS5UPDATE1.PUP` / `PS5UPDATE2.PUP` (and `PROSPEROUPDATE*` aliases) are supported. |
| `Failed to extract … (continuing)` | A single segment failed while the rest was still extracted. Check free space on the USB stick and the lines directly above the message. |
| `ssd0.system_b`, `ssd0.system_ex_b` or `wlanbt.bin` not decrypted | Installed firmware is newer than the PUP or in a different major version (see [Limitations](#limitations)). |
| Some extracted files look encrypted (high entropy) | They are SELF files. If `<name>.elf` exists next to them, the plaintext ELF is there. If not, see the `SELF` lines in the log. |
| `SELF: Firmware 0x…. kennt keinen Pager-Tabellen-Offset` | This firmware is not in `g_self_pager_tabs[]` in `self_decrypt.h` – SELF decryption is skipped (PUP extraction still works). |
| `SELF-Entschlüsselung fehlgeschlagen: <datei> (Schlüssel … nicht verfügbar?)` | The console could not decrypt this SELF (keys of another firmware family, or the file is not a SELF for this console). The PUP layer itself is not affected. |
| `PS5UPDATE1.PUP.dec` is still on the stick | Default `KEEP_DEC 1`. Build with `make CFLAGS="-Wall -Werror -g -DKEEP_DEC=0"` to delete it after a successful extraction. |
| Network PUP rejected | `file_header.flags & 1` marks network PUPs; they are not supported. Use a recovery/full PUP. |
| Nothing in the log | Check both `/mnt/usb0/pup1422.log` and `/data/pup1422.log`; the same lines also go to `klog`. |

### Sending the ELF manually

On an already exploited console, the ELF can be sent directly without
`make test`:

```bash
socat -t 0 -TCP:192.168.0.21:9021 < pup1422_decrypt_unpack.elf
```

## Brand assets

| File | Size | Use |
|---|---|---|
| `assets/logo.svg` / `assets/logo.png` | 120×120 / 512×512 (transparent) | main mark, avatar, README |
| `assets/favicon.png` / `assets/apple-touch-icon.png` | 64×64 / 180×180 | favicon / home screen icon |
| `assets/banner.svg` / `assets/banner.png` | 1280×320 | README header |
| `assets/social.svg` / `assets/social.png` | 1280×640 | GitHub social preview, link cards |

Palette: cyan `#21d9f3`, pink `#ff2d91`, background `#070b16`, text `#eaf3ff`.

## Limitations

(Unchanged compared to the individual tools)

- `ssd0.system_b`, `ssd0.system_ex_b`, `ssd0.preinst` are **exFAT** system images
  (not PFS – no EKPFS/MkPFS needed) and, like `wlanbt.bin`, are only delivered
  decrypted by `/dev/pup_update0` if the **installed** firmware is ≤ the target
  PUP and in the same major version (e.g. 14.20 → 14.22 is fine, 13.60 → 14.22
  is not). After that they can be mounted or unpacked with 7-Zip; the files inside
  are SELF again and are decrypted by the SELF pass.
  Why no EKPFS from the kernel: the PS5 kernel only holds SBL key handles
  (`tweakId`/`dataId`) – the actual keys stay in the security processor
  (see [`SELF_DECRYPTION.md`](SELF_DECRYPTION.md), section „Die System-Images …“).
- SELF files (`kernel.bin`, `updatemode.self`, `*_sec_ldr_*.bin`, …) are
  decrypted on the console via the kernel self-pager (`<file>.elf`). The keys
  stay in the security processor and cannot be extracted; therefore SELF
  decryption only works on a console of the matching firmware family. The
  pagertab offsets are known for 1.00–14.23 (13.60 and 14.22 verified here);
  for newer firmwares (e.g. 14.40/14.42) the offset is not known yet.
- SELF decryption needs kernel R/W to work (the payload gets it from the ELF
  loader / etaHEN); the payload's `ucred` rights are raised inside the process.
- Not every file inside the PUP is a SELF: the exFAT images (`ssd0.system_b`,
  `ssd0.system_ex_b`, `ssd0.preinst`) and firmware blobs for the co-processors
  (`titania.bls`, `eap_kbl.bin`, `emc_salina_*.bls`, `wlanbt.bin`, …) use
  their own formats and keys.
- Network PUPs (`file_header.flags & 1`) are rejected.
- For 14.22 you need an initial entry point (WebKit exploit → ELF loader on TCP
  9021 or etaHEN); the payload then requests the privileges itself.

## Credits

- **KernelKatio88** – Team / Research
  ([Kernelkatio88](https://github.com/Kernelkatio88))
- **skydoy** – Build & hardware tests
- **OVERDRIVE** – Team
- **zecoxao** – [ps5-pup-decrypt](https://github.com/zecoxao/ps5-pup-decrypt)
  (decryption logic, ioctl numbers, SDK port incl. `raise_privileges`)
  and [ps5-pup-unpacker](https://github.com/zecoxao/ps5-pup-unpacker)
  (extraction logic, filenames)
- **ps5-payload-dev** – SDK, ELF loader, deploy
  ([sdk](https://github.com/ps5-payload-dev/sdk)) and
  [ftpsrv](https://github.com/ps5-payload-dev/ftpsrv) (SELF pager table)
- **idlesauce** – [ps5-self-pager](https://github.com/idlesauce/ps5-self-pager)
  and [PS5-SELF-Decrypter](https://github.com/idlesauce/PS5-SELF-Decrypter)
  (SELF decryption method via the kernel pager table)
- **EchoStretch** – [ps5-app-dumper](https://github.com/EchoStretch/ps5-app-dumper)
  (13.60 pagertab entry)
- SpecterDev, LeGend, Scene-Collective/l0lhax/idc, LemonHaze – see the
  upstream READMEs

Only for your own console and research. No Sony binaries, no keys and no
firmware files in this repository.

## License

[GNU General Public License v3.0](LICENSE) (GPL-3.0), compatible with the
GPL-3.0-licensed [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) used
to build the payload.

Third-party research and tools referenced above (zecoxao's
`ps5-pup-decrypt` / `ps5-pup-unpacker`, the SDK, and the work named in the
credits) remain the property of their respective authors.
