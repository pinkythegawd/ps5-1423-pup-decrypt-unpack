#!/usr/bin/env python3
# modified for 14.23 by MikePinku (pinkythegawd)
"""End-to-end mock test for the decrypt + extract pipeline on the PC.

1. gen_mock_pup.py mock       -> creates mock/run/safe.PS5UPDATE.PUP (XOR mock
                                 oracle), expected.PS5UPDATE1.PUP.dec and mock/expected_final
2. tests/bin/test_decrypt.exe -> run inside mock/run
3. compare .dec and extracted files byte for byte with the expected data

Usage: python tests/run_mock_test.py [--keep]
Needs: tests/bin/test_decrypt.exe (build with tests/build_msvc.bat or clang)
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
BASE = TESTS / "mock"
RUN = BASE / "run"
EXPECTED_FILES = BASE / "expected_final"
OUT_DIR = RUN / "pup_extracted" / "PS5UPDATE1.PUP"
EXE = TESTS / "bin" / "test_decrypt.exe"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    keep = "--keep" in sys.argv[1:]
    if not EXE.is_file():
        print(f"FAIL: {EXE} not found - run tests\\build_msvc.bat first")
        return 2

    gen = TESTS / "gen_mock_pup.py"
    r = subprocess.run([sys.executable, str(gen), str(BASE)], cwd=str(TESTS))
    if r.returncode != 0:
        return r.returncode

    r = subprocess.run([str(EXE)], cwd=str(RUN))
    if r.returncode != 0:
        print(f"FAIL: test_decrypt.exe exit code {r.returncode}")
        return 1

    errors: list[str] = []
    dec = RUN / "PS5UPDATE1.PUP.dec"
    exp_dec = RUN / "expected.PS5UPDATE1.PUP.dec"
    if not dec.is_file() or sha256(dec) != sha256(exp_dec):
        errors.append("PS5UPDATE1.PUP.dec differs from expected")

    expected = sorted(p for p in EXPECTED_FILES.rglob("*") if p.is_file())
    for p in expected:
        rel = p.relative_to(EXPECTED_FILES)
        got = OUT_DIR / rel
        if not got.is_file():
            errors.append(f"missing extracted file: {rel}")
        elif sha256(got) != sha256(p):
            errors.append(f"extracted file differs: {rel}")

    got_files = {p.relative_to(OUT_DIR) for p in OUT_DIR.rglob("*") if p.is_file()}
    exp_rel = {p.relative_to(EXPECTED_FILES) for p in expected}
    for extra in sorted(got_files - exp_rel):
        errors.append(f"unexpected extra file: {extra}")

    if errors:
        print("FAIL")
        for e in errors:
            print(" -", e)
        return 1
    print(f"OK: .dec matches, {len(expected)} extracted files match byte for byte")

    if not keep:
        shutil.rmtree(BASE, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
