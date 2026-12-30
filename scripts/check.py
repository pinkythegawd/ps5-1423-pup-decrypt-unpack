#!/usr/bin/env python3
# modified for 14.23 by MikePinku (pinkythegawd)
"""Repository consistency checks (run locally and in CI).

Checks:
  * required source, test, documentation and banner assets exist
  * banner SVG/PNG assets are valid
  * README local links and required sections are present
  * legacy firmware references are gone (documented exceptions only)
  * no build artifacts are tracked and .gitignore covers them
  * protected PUP oracle, network-PUP rejection and 14.23 pager code are present
  * SHA256SUMS.txt names the two 14.23 ELFs and matches README hashes; when the
    ELFs are present locally, their hashes must match SHA256SUMS.txt too
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_ELFS = ("pup1423_decrypt_unpack.elf", "kernel1423_decrypt.elf")

# Build legacy tokens without embedding them literally in this script's source,
# so the repository-wide legacy scan does not flag the scanner itself.
LEGACY_NUM = "14" + "22"
LEGACY_DOT = "14" + "." + "22"
LEGACY_RE = re.compile(r"(?i)(" + re.escape(LEGACY_NUM) + "|" + re.escape(LEGACY_DOT) + ")")
ALLOWED_README_PHRASE = "original " + LEGACY_DOT + " work"
ALLOWED_PAGER_ENTRY = "  { 0x" + LEGACY_NUM + ", 0xE13E00 },"

errors: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


REQUIRED = [
    "README.md",
    "LICENSE",
    "Makefile",
    "SHA256SUMS.txt",
    ".gitignore",
    "pup_tool.c",
    "inflate.h",
    "self_decrypt.h",
    "kernel_only.h",
    "compile_test.bat",
    "compile_test_extract.bat",
    "assets/banner.svg",
    "assets/banner.png",
    "scripts/check.py",
    "tests/build_msvc.bat",
    "tests/gen_mock_pup.py",
    "tests/run_mock_test.py",
    "tests/test_decrypt.c",
    "tests/test_extract.c",
    "tests/test_inflate.c",
    "tests/test_pager_table.c",
    "tests/shim/shim.c",
    "tests/shim/unistd.h",
    "tests/shim/ps5/kernel.h",
    "tests/shim/ps5/klog.h",
    "tests/shim/sys/ioctl.h",
    ".github/workflows/verify.yml",
]

for rel in REQUIRED:
    check((ROOT / rel).is_file(), f"missing required file: {rel}")

# Banner assets: well-formed SVG with a viewBox, and a real PNG header.
banner_svg = ROOT / "assets/banner.svg"
if banner_svg.is_file():
    try:
        svg_root = ET.parse(banner_svg).getroot()
        check(
            svg_root.tag.endswith("svg") and "viewBox" in svg_root.attrib,
            "assets/banner.svg: expected an <svg> root with a viewBox",
        )
    except ET.ParseError as exc:
        check(False, f"assets/banner.svg: malformed XML: {exc}")
banner_png = ROOT / "assets/banner.png"
if banner_png.is_file():
    check(
        banner_png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n",
        "assets/banner.png: not a PNG file",
    )

# README local links (ignore anchors and external URLs).
readme = (ROOT / "README.md").read_text(encoding="utf-8")
for target in re.findall(r"\]\(([^)]+)\)", readme):
    target = target.strip()
    if target.startswith(("http://", "https://", "#", "mailto:")):
        continue
    path = target.split("#", 1)[0].split("?", 1)[0]
    if path:
        check((ROOT / path).exists(), f"README link target missing: {target}")

for heading in (
    "How it works",
    "Configuration",
    "Limitations",
    "Hardware test",
    "What would need to change for a new firmware",
):
    found = re.search(r"^##\s+" + re.escape(heading) + r"\s*$", readme, re.M) is not None
    check(found, f"README.md: missing required section: ## {heading}")

# README may only mention the prior firmware inside the attribution phrase.
check(LEGACY_NUM not in readme, "README.md: legacy firmware number must not appear")
for lineno, line in enumerate(readme.splitlines(), 1):
    if LEGACY_RE.search(line):
        residual = line.replace(ALLOWED_README_PHRASE, "")
        check(
            ALLOWED_README_PHRASE in line and not LEGACY_RE.search(residual),
            f"README.md:{lineno}: legacy firmware reference outside attribution phrase",
        )

# Tracked files via git (artifacts and legacy checks apply to the repository).
tracked: list[str] = []
try:
    out = subprocess.check_output(
        ["git", "ls-files", "-z"], cwd=ROOT, stderr=subprocess.DEVNULL
    )
    tracked = [p for p in out.decode("utf-8").split("\0") if p]
except (OSError, subprocess.CalledProcessError):
    pass

ARTIFACT_RE = re.compile(r"(?i)\.(o|obj|exe|pdb|elf|dec|pup|log|zip)$")
for rel in tracked:
    check(not LEGACY_RE.search(rel), f"legacy firmware reference in tracked path: {rel}")
    check(not ARTIFACT_RE.search(rel), f"tracked build artifact: {rel}")
    if rel in ("README.md", "LICENSE"):
        continue
    p = ROOT / rel
    if not p.is_file():
        continue
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        continue
    if rel == "self_decrypt.h":
        check(
            text.count(ALLOWED_PAGER_ENTRY) == 1,
            "self_decrypt.h: expected exactly one compatibility pager entry",
        )
        text = text.replace(ALLOWED_PAGER_ENTRY, "")
    for lineno, line in enumerate(text.splitlines(), 1):
        if LEGACY_RE.search(line):
            errors.append(f"{rel}:{lineno}: legacy firmware reference")
            break

ignore_file = ROOT / ".gitignore"
if ignore_file.is_file():
    ignore_patterns = {ln.strip() for ln in ignore_file.read_text(encoding="utf-8").splitlines()}
    for pattern in ("*.elf", "*.dec", "*.PUP", "*.pup", "*.log", "*.zip"):
        check(pattern in ignore_patterns, f".gitignore: missing pattern {pattern}")

# Protected behavior and pager table invariants.
pup_src = (ROOT / "pup_tool.c").read_text(encoding="utf-8")
for token in (
    "0xC0104401",
    "0xC0184402",
    "0xC0184403",
    "0xC0184404",
    "0xC0184405",
    "0xC0284406",
    "(fh.flags & 1u) != 0",
):
    check(token in pup_src, f"pup_tool.c: expected protected code token missing: {token}")

self_src = (ROOT / "self_decrypt.h").read_text(encoding="utf-8")
for token in (
    "{ 0x1423, 0xE13E00 }",
    "static inline uint32_t self_pager_offset_for_fw",
    "UNVERIFIED on real 14.23 hardware",
):
    check(token in self_src, f"self_decrypt.h: expected 14.23 pager invariant missing: {token}")

# Checksums: parse SHA256SUMS.txt and compare README plus any local ELF files.
sums: dict[str, str] = {}
sums_file = ROOT / "SHA256SUMS.txt"
if sums_file.is_file():
    for line in sums_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(\S+)", line)
        if not m:
            errors.append(f"SHA256SUMS.txt: malformed line: {line!r}")
            continue
        digest, name = m.group(1).lower(), m.group(2)
        check(name in EXPECTED_ELFS, f"SHA256SUMS.txt: unexpected artifact name: {name}")
        check(name not in sums, f"SHA256SUMS.txt: duplicate entry: {name}")
        sums[name] = digest

for name in EXPECTED_ELFS:
    check(name in sums, f"SHA256SUMS.txt: missing entry for {name}")
    check(name in readme, f"README.md: missing artifact name {name}")
    if name in sums:
        check(
            sums[name].upper() in readme.upper(),
            f"README.md: does not contain the current {name} SHA-256 ({sums[name].upper()})",
        )

local_checked = 0
for name in EXPECTED_ELFS:
    p = ROOT / name
    if p.is_file():
        local_checked += 1
        if name in sums:
            check(sha256(p) == sums[name], f"SHA256SUMS.txt: hash mismatch for local {name}")

if errors:
    print("FAIL")
    for err in errors:
        print(" -", err)
    sys.exit(1)
print(
    f"OK: {len(REQUIRED)} required files, README links/sections, legacy scan, "
    f"tracked-artifact scan and SHA256SUMS verified "
    f"({local_checked}/{len(EXPECTED_ELFS)} local ELF hashes checked)"
)
