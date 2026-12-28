#!/usr/bin/env bash
# Build hvdump.elf — PS5 HV-Region-Scanner (physisch via /dev/dmem0)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
: "${PS5_PAYLOAD_SDK:?set PS5_PAYLOAD_SDK to ps5-payload-sdk v0.50}"
"$PS5_PAYLOAD_SDK/bin/prospero-clang" -Wall -Wextra -O2 \
    -o "$HERE/hvdump_raw.elf" "$HERE/ps5_hvdump.c"
"$PS5_PAYLOAD_SDK/bin/prospero-strip" -s "$HERE/hvdump_raw.elf" \
    -o "$HERE/hvdump.elf"
sha256sum "$HERE/hvdump.elf"
echo "Build OK: $HERE/hvdump.elf"
