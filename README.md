![PS5 14.23 — PUP Decrypt + Unpack](assets/banner.svg)

![firmware 14.23](https://img.shields.io/badge/firmware-14.23-21d9f3?style=for-the-badge&labelColor=070b16)
![hardware test not performed](https://img.shields.io/badge/hardware%20test-not%20performed-ff2d91?style=for-the-badge&labelColor=070b16)

# PS5 14.23 – PUP Decrypt + Unpack (Single Payload)

**14.23 port by [MikePinku (pinkythegawd)](https://github.com/pinkythegawd), based on the original 14.22 work by KernelKatio88, skydoy and OVERDRIVE. Licensed under [GPL-3.0](LICENSE).**

A single source tree for PlayStation 5 firmware **14.23** with **two payloads**:

- **`pup1423_decrypt_unpack.elf`** – decrypts a PUP, unpacks all components and
  decrypts the embedded SELF files directly in the same process (full payload).
- **`kernel1423_decrypt.elf`** – slim **kernel-only payload**
  (`-DKERNEL_ONLY=1`): decrypts only the `kernel.bin` segment (ID 5) straight
  from the PUP – no `.dec` intermediate file, no other PUP components. If the
  extracted file is a SELF, the SELF pass writes `kernel.bin.elf`.

> **14.23 status:** the code builds cleanly with `-Wall -Werror` and the host
> tests pass, but **this port has not been tested on a real PS5 14.23 console**.
> The 14.23 self-pager entry `{ 0x1423, 0xE13E00 }` is a candidate inherited
> from upstream and is **UNVERIFIED on real 14.23 hardware**. The previous
> firmware's compatibility entry is preserved unchanged. See
> [Hardware test](#hardware-test) and [Limitations](#limitations).

## Contents

- [How it works](#how-it-works)
- [Kernel-only payload](#kernel-only-payload)
- [SELF decryption](#self-decryption)
- [Preparation](#preparation)
- [Build & send](#build--send)
- [Output on the USB stick](#output-on-the-usb-stick)
- [Configuration](#configuration)
- [Verification](#verification)
- [Hardware test](#hardware-test)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [What would need to change for a new firmware](#what-would-need-to-change-for-a-new-firmware)
- [Credits](#credits)
- [License](#license)

## How it works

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
3. **SELF decrypt** – extracted files that start with the SELF magic
   (`0xEEF51454` PS5 / `0x1D3D154F` PS4) are SELF files (ELF structure in
   plaintext, segment data AES-encrypted with hardware-bound keys). The payload
   maps every SELF segment through the **kernel self-pager** (`pagertab` swap,
   same method as idlesauce/ps5-self-pager, EchoStretch/ps5-app-dumper and
   ps5-payload-dev/ftpsrv) and writes the plaintext ELF next to it as
   `<file>.elf`. The keys never leave the security processor.

On-console flow:

- Read the BLS header (`0x400` bytes, magic `0x32424C53`) from `INPUT_PUP` and
  verify it with `encsrv_verify_blsheader` (`0xC0104401`).
- For each BLS entry (`PS5UPDATE1.PUP` / `PS5UPDATE2.PUP`; `PROSPEROUPDATE1.PUP`
  / `PROSPEROUPDATE2.PUP` are accepted as aliases; start = `block_offset * 512`):
  - decrypt the inner PUP header (`0xC0184402`, `translate_type`)
  - `verify_segments` for `0xE0000000` and `0xF0000000` segments
    (`0xC0184403` / `0xC0184404`)
  - decrypt segments (`0xC0184405`) or block-wise via tables (`0xC0284406`),
    with `aligned_alloc(0x4000, ...)` buffers
  - output: `/mnt/usb0/<entryname>.dec`
- Network PUPs are rejected: the header flag `file_header.flags & 1` (checked as
  `(fh.flags & 1u) != 0`) marks a network PUP, which is not supported.
- Immediately afterwards `extract_pup()` runs on the `.dec` file:
  - magic `0xEEF51454`, `segment_count` from `0x20`, `pup_segment` (0x20 bytes)
  - inflate zlib segments (`flags & 8`), block tables (`flags & 0x800`:
    `32 * blockCount` + `pup_block_info{offset,size}` per block),
    `blockSize = 1 << (((flags & 0xF000) >> 12) + 12)`,
    `mask = (flags2 & 1) ? 0x1ff : 0xf`
  - skip `0xE0000000` / `0xF0000000` signature/watermark segments
  - ID → filename as in `PUP.cpp` (`eula.xml`, `kernel.bin`, `titania.bls`,
    `/dev/ssd0.system_b`, …), `unknown/<ID>.img`,
    `tables/<ID>_for_<ownerID>.img`
  - after each extracted file: if it starts with the SELF magic (`0xEEF51454`
    PS5 / `0x1D3D154F` PS4), run the SELF pass (see
    [SELF decryption](#self-decryption)).
- Privileges: the payload raises its own `ucred` authid/caps
  (`kernel_set_ucred_authid` / `kernel_set_ucred_caps`) until `/dev/pup_update0`
  opens (the candidate list is in `raise_privileges()`; on the upstream test
  console `0x4801000000000013` worked). An additionally running kstuff-ng does
  not hurt.

The oracle ioctl constants (`0xC0104401`–`0xC0284406`), the decrypt flow and the
`ucred` privilege sequence are unchanged from the upstream toolchain.

## Kernel-only payload

`kernel1423_decrypt.elf` is built from the same `pup_tool.c` with
`-DKERNEL_ONLY=1` (`kernel_only.h`, `make kernel`). It is meant for extracting
only the kernel of the PUP without writing the multi-GB `.dec` file or every
other component:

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
  ├── kernel.bin       # decrypted PUP segment (14.23: untested on hardware)
  └── kernel.bin.elf   # only if kernel.bin is a SELF
/mnt/usb0/pup1423.log  # same log (also /data/pup1423.log + klog)
```

In the upstream authors' prior-firmware hardware run, `kernel.bin` was **not a
SELF** (first bytes `0x98BD6337`, high entropy, no ELF/SELF/SLB2 magic); it was
kept and no `.elf` was written. Whether 14.23 behaves the same is unknown
because no 14.23 hardware run has been performed.

Send it the same way as the full payload, e.g.
`socat -t 0 -TCP:<PS5-IP>:9021 < kernel1423_decrypt.elf` or
`make test-kernel PS5_HOST=<PS5-IP> PS5_PORT=9021`. It needs the same entry
point / privileges (`etaHEN`/`elfldr` with kernel patches, `/dev/pup_update0`
and this firmware's self-pager table).

## SELF decryption

Some extracted files are **SELF** (Signed ELF): ELF header and program headers
are plaintext, but segment data is AES-encrypted with keys held by the
console's security processor. SELF files cannot be decrypted on a PC without
those keys – the console's kernel decrypts them for us:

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

The pager table address is firmware-specific (`KERNEL_ADDRESS_DATA_BASE + offset`).
Lookup is exact-match only: `self_pager_init()` gets the firmware word via
`kernel_get_fw_version() >> 16` and calls `self_pager_offset_for_fw(fw)`, which
scans `g_self_pager_tabs[]` in `self_decrypt.h`. For 14.23, `fw = 0x1423`
resolves to offset `0xE13E00`, so the table address is
`KERNEL_ADDRESS_DATA_BASE + 0xE13E00`.

| Firmware | Offset | Verification |
|---|---|---|
| 13.60 | `0xE03910` | verified in the 13.60 kernel dump: `pagertab` @ `0xffffffff81cd3910`, `DATA_BASE` = `0xffffffff80ed0000`; `[5] == [8]`, `[7] = selfpagerops` |
| 14.00, 14.10, 14.20, **14.23** | `0xE13E00` | 14.23 is a candidate inherited from upstream, derived for the `0x1400`–`0x1423` family from an earlier kernel dump (`pagertab` @ `0xffffffff81d03e00`, `DATA_BASE` = `0xffffffff80ef0000`, identical to ftpsrv); **UNVERIFIED on real 14.23 hardware** |
| 14.40, 14.42 | unknown | not present in `g_self_pager_tabs[]`; SELF decryption is skipped with a log message and PUP extraction still works |
| other firmwares | see `g_self_pager_tabs[]` in `self_decrypt.h` | inherited from ftpsrv / ps5-app-dumper; exact-match lookup, no range fallback |

The prior firmware's compatibility entry is preserved unchanged in
`g_self_pager_tabs[]` alongside the 14.23 candidate. Lookup never extrapolates
from neighbouring firmware versions: if the firmware word is not listed, the
offset is `0` and the SELF pass is skipped (with a log message).

Notes:

- The SELF file is copied to `/data/pup1423_self_tmp.self` first, because USB
  file systems (exFAT/FAT32) usually do not support `mmap()`; the temporary
  file is removed afterwards.
- The original encrypted file stays untouched; only `<file>.elf` is added.
- In the upstream authors' prior-firmware run, only `updatemode.self` carried
  the SELF magic; `kernel.bin` and the other files did not. The 14.23 content
  has not been inspected here.

## Preparation

USB stick, root directory:

```
/mnt/usb0/safe.PS5UPDATE.PUP     # 14.23 PUP (verify its SHA-256 against Sony's UpdateList.xml)
```

Recommended: format the USB stick as **exFAT or FAT32**. Make sure there is
enough free space for the `.dec` intermediate file and the extracted files
when using the full payload.

## Build & send

```bash
wget https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
sudo unzip -d /opt ps5-payload-sdk.zip
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk

make             # builds pup1423_decrypt_unpack.elf + kernel1423_decrypt.elf
make kernel      # builds only kernel1423_decrypt.elf (kernel-only payload)

export PS5_HOST=<PS5-IP>    # e.g. 192.168.0.21
export PS5_PORT=9021        # elfldr / etaHEN
make test         # sends the full payload (only when PS5_HOST + PS5_PORT are set)
make test-kernel  # sends the kernel-only payload (only when PS5_HOST + PS5_PORT are set)

# or manually:
socat -t 0 -TCP:$PS5_HOST:$PS5_PORT < pup1423_decrypt_unpack.elf
socat -t 0 -TCP:$PS5_HOST:$PS5_PORT < kernel1423_decrypt.elf
```

The Makefile still has defaults for `PS5_HOST`/`PS5_PORT`, but the deployment
targets are intended to be run with both variables explicitly set for your
console.

On Windows, `compile_test.bat` builds both ELFs natively with
`%PS5_PAYLOAD_SDK%\win\prospero-clang.cmd` when clang is on `PATH`, or falls
back to WSL + `make`. `PS5_PAYLOAD_SDK` is required (there is no hard-coded
SDK path).

### Toolchain used for this port

The repository does not commit build artifacts. The reference builds recorded
in `SHA256SUMS.txt` were produced locally on Windows with:

- **Compiler:** MSYS2 `clang` / LLVM **23.1.6** (target `x86_64-sie-ps5` via
  the SDK wrapper), `-Wall -Werror -g`, with zero warnings
- **SDK:** `ps5-payload-dev/sdk` **v0.50**, extracted to a temporary directory
  (`PS5_PAYLOAD_SDK` pointing there)
- **Environment-only SDK fix (not committed):** the temporary SDK's Windows
  `win/prospero-clang.cmd` wrapper was adjusted to mirror the Unix wrapper's
  clang-20+ CRT handling (`-fvisibility-nodllstorageclass=default`, clearing
  the explicit CRT library list and setting `SCE_PROSPERO_SDK_DIR`), and
  `bin/prospero-clang` was pointed at that wrapper so plain `make` works from
  MSYS2 bash. No SDK workaround lives in this repository.

The host tests were compiled locally with the same MSYS2 clang 23.1.6 (MSVC
`cl.exe` was not installed); `tests/build_msvc.bat` remains available for MSVC.
CI rebuilds the payloads on Linux with the latest SDK and uploads the two
artifacts to the workflow run.

## Output on the USB stick

Full payload:

```
/mnt/usb0/PS5UPDATE1.PUP.dec            # decrypted PUP (intermediate file)
/mnt/usb0/PS5UPDATE2.PUP.dec            # only for a recovery PUP
/mnt/usb0/pup_extracted/PS5UPDATE1.PUP/ # extracted individual files
  ├── 1_eula.xml
  ├── 2_updatemode.self                 # SELF (original, still encrypted)
  ├── 2_updatemode.self.elf             # SELF decrypted -> normal ELF (new)
  ├── 5_kernel.bin                      # PUP segment ID 5
  ├── 11_titania.bls
  ├── tables/…_for_….img
  ├── dev/515_ssd0.system_b
  ├── unknown/<ID>.img
  └── …
/mnt/usb0/pup1423.log                   # full log (also /data/pup1423.log)
```

`KEEP_DEC 0` in `pup_tool.c` deletes the `.dec` file after a successful
extraction (default is `KEEP_DEC 1`, i.e. the `.dec` is kept).

With `kernel1423_decrypt.elf` (kernel-only payload) only these files are
created:

```
/mnt/usb0/pup_kernel/PS5UPDATE1.PUP/
  ├── kernel.bin                      # decrypted PUP segment ID 5
  └── kernel.bin.elf                  # only if kernel.bin is a SELF
/mnt/usb0/pup1423.log                 # full log (also /data/pup1423.log)
```

Entries without segment ID 5 (for example a recovery PUP) are skipped with
`kernel.bin (segment ID 5) not found ... (skipping)` and no directory is
created for them. No `PS5UPDATE*.PUP.dec` intermediate and no other extracted
components are written in kernel-only mode.

## Configuration

All paths and flags are `#ifndef`-guarded and can be overridden at build time:

| Define | Default | Meaning |
|---|---|---|
| `INPUT_PUP` | `/mnt/usb0/safe.PS5UPDATE.PUP` | input PUP on the USB stick |
| `OUTPUT_ROOT` | `/mnt/usb0/pup_extracted` | extraction directory (full payload) |
| `KERNEL_OUT_DIR` | `/mnt/usb0/pup_kernel` | output directory (kernel-only payload): `<entry>/kernel.bin` + `.elf` |
| `KERNEL_ONLY` | `0` | `1` = kernel-only mode (set automatically by `make kernel` / `kernel1423_decrypt.elf`) |
| `LOG_PATH_USB` | `/mnt/usb0/pup1423.log` | log on the USB stick |
| `LOG_PATH_DATA` | `/data/pup1423.log` | copy of the log on internal storage |
| `PUP_DEVICE` | `/dev/pup_update0` | decryption oracle device |
| `DEC_DIR` | `/mnt/usb0` | location of the `.dec` intermediate file |
| `KEEP_DEC` | `1` | `0` = delete the `.dec` after successful extraction |
| `DECRYPT_SELF` | `1` | `1` = decrypt extracted SELF files via the kernel self-pager to `<file>.elf`, `0` = off |
| `SELF_TMP_PATH` | `/data/pup1423_self_tmp.self` | temporary copy on internal storage (needed because USB file systems usually do not support `mmap()`) |

Example:

```bash
make CFLAGS="-Wall -Werror -g -DKEEP_DEC=0"
# kernel-only with a custom output directory:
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
./pup1423_decrypt_unpack.elf -i /mnt/usb0/safe.PS5UPDATE.PUP -o /mnt/usb0/out -d
```

`make test` / `elfldr` start the ELF without arguments, so the defaults apply
there. `KERNEL_ONLY`, `KEEP_DEC` and `DECRYPT_SELF` remain compile-time switches.

## Verification

Build artifacts are **not committed** (`.gitignore` covers `*.elf`, `*.dec`,
`*.PUP`, `*.log`, `*.zip` and test outputs). The two reference builds produced
from this tree during the 14.23 port are:

```
pup1423_decrypt_unpack.elf   158,248 bytes
SHA-256  8BEF2F24568EA08E275371B6908CAC7B8ABB69774A88C9F60E9EEF656E724D87

kernel1423_decrypt.elf       154,784 bytes
SHA-256  BD4DA740D18849737ADBAAD28B1FA4C6D2F8007AAAD0B7B1E608D7332E84F0AE
```

`SHA256SUMS.txt` lists those two artifacts. `python scripts/check.py` validates
the repository layout, required README sections, version strings, tracked
artifacts, protected source invariants, and the checksum entries; if the two
ELFs are present locally it also verifies their hashes against
`SHA256SUMS.txt`. The reference hashes include `-g` debug info, so rebuilding
with a different compiler, SDK path or build directory can produce different
bytes; the recorded checksums identify the reference artifacts from this port,
not a cross-platform reproducible-build guarantee.

### Host tests (Windows, MSYS2 clang 23.1.6)

All host tests passed on this port:

- `tests/test_pager_table.c` – verifies every pager-table entry resolves, that
  `0x1423` maps to `0xE13E00`, and that lookup is exact-match only (neighbours
  such as `0x1421`, `0x1424` and `0x1440` return `0`).
- `tests/run_mock_test.py` – end-to-end mock `/dev/pup_update0` oracle test:
  generated `.dec` matches byte for byte and 7 extracted files match byte for
  byte (8 extractions, 1 duplicate ID overwrite).
- `tests/test_extract.c` – `extract_pup()` on the generated fixture matches
  all 7 expected files byte for byte.
- `tests/test_inflate.c` – streaming/memory inflate matches for full and
  truncated output lengths.
- `pup_tool_test.exe -h` / `pup_tool_kernel.exe -h` – print the 14.23 usage
  banner and exit 0.
- `python scripts/check.py` – passes with the two local ELFs present.

CI runs `scripts/check.py` (without needing local ELF files) and rebuilds both
payloads with `-Wall -Werror` using the latest ps5-payload-sdk, uploading them
as workflow artifacts.

## Hardware test

### PS5 14.23 hardware test: not performed

No PS5 on firmware 14.23 was available during this port, and `PS5_HOST` /
`PS5_PORT` were unset on the build host. Therefore `make test` and
`make test-kernel` were **not** run, and no 14.23 console results exist for
this branch yet. The 14.23 self-pager candidate offset
`{ 0x1423, 0xE13E00 }` must be treated as **UNVERIFIED on real 14.23
hardware**.

| Item | 14.23 result |
|---|---|
| Hardware test date | N/A |
| Console / firmware | N/A |
| Host / environment | N/A |
| Exit code | N/A |
| Extracted files | N/A |
| Kernel-only result | N/A |
| SELF decryption result | N/A |

The upstream authors reported successful real-hardware runs for the
original 14.22 work; those results are prior-firmware evidence only and do not
validate this 14.23 port or the 14.23 pager candidate.

To test on your own 14.23 console, set `PS5_HOST` and `PS5_PORT` and run
`make test` and `make test-kernel`, then check `pup1423.log` for the pager
lines and extraction results before relying on the offsets.

## Troubleshooting

| Symptom (in `pup1423.log`) | Cause / fix |
|---|---|
| `No authid could open /dev/pup_update0` | The payload could not raise its privileges. Make sure the ELF is loaded through etaHEN / elfldr with kernel patches (kstuff-ng) active, then run it again. The log lists every authid candidate and its `open()` result. |
| `Failed to open /mnt/usb0/safe.PS5UPDATE.PUP` | The USB stick is not mounted at `/mnt/usb0` or the file name/location is wrong. Use a FAT32 or exFAT stick and put the PUP in the root directory as `safe.PS5UPDATE.PUP`. |
| `Invalid BLS header magic` | The file is not a PS5 PUP (or it is truncated/corrupted). Use the complete official 14.23 PUP and verify its SHA-256 against Sony's `UpdateList.xml`. |
| `Invalid BLS entry count` / `Unknown BLS entry name` | The PUP is not a PS5 system update (for example a game patch or a network PUP). Only `PS5UPDATE1.PUP` / `PS5UPDATE2.PUP` (and `PROSPEROUPDATE*` aliases) are supported. |
| `Failed to extract … (continuing)` | A single segment failed while the rest was still extracted. Check free space on the USB stick and the lines directly above the message. |
| `ssd0.system_b`, `ssd0.system_ex_b` or `wlanbt.bin` not decrypted | Installed firmware is newer than the PUP or in a different major version (see [Limitations](#limitations)). |
| Some extracted files look encrypted (high entropy) | They are SELF files. If `<name>.elf` exists next to them, the plaintext ELF is there. If not, see the `SELF` lines in the log. |
| `SELF: Firmware 0x…. kennt keinen Pager-Tabellen-Offset` | This firmware is not in `g_self_pager_tabs[]` in `self_decrypt.h` – SELF decryption is skipped (PUP extraction still works). Firmwares such as 14.40/14.42 are currently in this category. |
| `SELF-Entschlüsselung fehlgeschlagen: <datei>` | The console could not decrypt this SELF (keys of another firmware family, the file is not a SELF for this console, or – on 14.23 – the candidate pager offset is wrong). The PUP layer itself is not affected. |
| `PS5UPDATE1.PUP.dec` is still on the stick | Default `KEEP_DEC 1`. Build with `make CFLAGS="-Wall -Werror -g -DKEEP_DEC=0"` to delete it after a successful extraction. |
| Network PUP rejected | `file_header.flags & 1` marks network PUPs; they are not supported. Use a recovery/full PUP. |
| Nothing in the log | Check both `/mnt/usb0/pup1423.log` and `/data/pup1423.log`; the same lines also go to `klog`. |

### Sending the ELF manually

On an already exploited console, the ELF can be sent directly without
`make test`:

```bash
socat -t 0 -TCP:192.168.0.21:9021 < pup1423_decrypt_unpack.elf
```

## Limitations

- `ssd0.system_b`, `ssd0.system_ex_b`, `ssd0.preinst` are **exFAT** system
  images (not PFS – no EKPFS/MkPFS needed) and, like `wlanbt.bin`, are only
  delivered decrypted by `/dev/pup_update0` if the **installed** firmware is
  ≥ the target PUP and in the same major version. After that they can be
  mounted or unpacked with 7-Zip; the files inside are SELF again and are
  decrypted by the SELF pass. The PS5 kernel only holds SBL key handles
  (`tweakId`/`dataId`); the actual keys stay in the security processor.
- Only files that actually carry the SELF magic are decrypted on the console
  via the kernel self-pager (`<file>.elf`). Keys stay in the security processor
  and cannot be extracted; therefore SELF decryption only works on a console
  of the matching firmware family.
- The pager-table entries cover firmware 1.00–14.23 (the 13.60 entry was
  verified from a kernel dump; the 14.23 entry is inherited and **UNVERIFIED on
  real 14.23 hardware**). For newer firmwares such as **14.40/14.42 the pager
  offset is not known yet**; SELF decryption is skipped there, while PUP
  extraction still works. Lookup is exact-match only, with no range fallback.
- SELF decryption needs kernel R/W to work (the payload gets it from the ELF
  loader / etaHEN); the payload's `ucred` rights are raised inside the process.
  If the 14.23 candidate pager offset is wrong on a real 14.23 console, the
  SELF pass will log a pager/read failure and no `.elf` will be produced; the
  PUP decrypt/unpack stage is still separate.
- In the upstream authors' prior-firmware hardware run, `kernel.bin` (segment
  ID 5) remained **opaque** even after PUP-layer decryption (whole-file entropy
  8.00 bit/byte, no ELF/SELF/SLB2 magic, no readable strings, first 4 bytes
  `0x98BD6337`). That is a second encryption layer that `/dev/pup_update0`
  does not remove. 14.23 has not been tested; the plaintext kernel comes only
  from a live kernel dump / kernel R/W, not from the PUP.
- Not every file inside the PUP is a SELF: exFAT images (`ssd0.system_b`,
  `ssd0.system_ex_b`, `ssd0.preinst`) and firmware blobs for the co-processors
  (`titania.bls`, `eap_kbl.bin`, `emc_salina_*.bls`, `wlanbt.bin`, …) use their
  own formats and keys.
- Network PUPs (`file_header.flags & 1`) are rejected.
- For 14.23 you need an initial entry point (WebKit exploit → ELF loader on TCP
  9021 or etaHEN); the payload then requests the privileges itself.
- **No real 14.23 hardware test has been performed for this port.** All
  statements about 14.23 behavior beyond clean compilation and host tests are
  expectations inherited from the upstream toolchain, not console results.

## What would need to change for a new firmware

1. **Find and verify the kernel pager table offset.** The pager offset is
   firmware-specific and is relative to `KERNEL_ADDRESS_DATA_BASE`. Do not
   invent or extrapolate it: obtain it from the matching firmware's kernel dump
   or a trusted upstream source (e.g. ftpsrv / ps5-app-dumper), then add an
   exact `{ 0x14XX, offset }` entry to `g_self_pager_tabs[]` in
   `self_decrypt.h`. `self_pager_offset_for_fw()` intentionally has no range
   fallback: an unlisted firmware returns `0` and SELF decryption is skipped.
2. **Validate the pager on real hardware.** On the target console, verify
   `pagertab[2]` (vnode ops) and `pagertab[7]` (self ops) at
   `KERNEL_ADDRESS_DATA_BASE + offset`, decrypt a SELF file to `<file>.elf`,
   and only then remove the `UNVERIFIED` marker in the header comment and
   README. For 14.40/14.42 the offset is currently unknown and must not be
   guessed.
3. **Check the PUP container and segment layout.** Compare a PUP from the new
   firmware against the parser assumptions in `pup_tool.c` / `kernel_only.h`:
   BLS magic, entry names, `file_header.flags`, segment count, compression and
   block-table flags, ID-to-filename mapping, and the kernel segment ID. Update
   the parsers only from observed format evidence. Keep the network-PUP
   rejection (`file_header.flags & 1`) and the `/dev/pup_update0` ioctl oracle
   flow intact; do not invent offsets or key material.
4. **Update version-specific naming and tests.** Rename the ELF outputs in the
   `Makefile`, log paths (`/mnt/usb0/pupYYYY.log`, `/data/pupYYYY.log`,
   `SELF_TMP_PATH`), banners/help text, mock fixture data, `scripts/check.py`,
   CI artifact names, this README, and `SHA256SUMS.txt`. Add or update a host
   regression test for the new pager entry, preserve GPL-3.0 and the original
   credits, and add the modification notice to changed file headers.
5. **Re-run everything.** Build both payloads with `-Wall -Werror`, run all
   host tests and `scripts/check.py`, regenerate `SHA256SUMS.txt`, and perform
   a real hardware test of both the full and kernel-only payloads before
   claiming support for the new firmware.

## Credits

- **MikePinku (pinkythegawd)** – 14.23 port, rebrand, pager lookup helper and
  host regression test ([pinkythegawd](https://github.com/pinkythegawd))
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

The original 14.22 work was created by KernelKatio88, skydoy and OVERDRIVE;
this repository is a 14.23 fork that preserves their architecture and credits.

Only for your own console and research. No Sony binaries, keys and no firmware
files are included in this repository.

## License

[GNU General Public License v3.0](LICENSE) (GPL-3.0), compatible with the
GPL-3.0-licensed [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) used
to build the payload. The `LICENSE` text is kept verbatim.

Modified for 14.23 by MikePinku (pinkythegawd), based on the
original 14.22 work by KernelKatio88, skydoy and OVERDRIVE. Changed source and
script headers carry the notice `modified for 14.23 by MikePinku (pinkythegawd)`;
original author lines and credits are preserved.

Third-party research and tools referenced above (zecoxao's
`ps5-pup-decrypt` / `ps5-pup-unpacker`, the SDK, and the work named in the
credits) remain the property of their respective authors.
