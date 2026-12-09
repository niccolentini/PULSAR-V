#!/usr/bin/env python3
"""Fail the build if a linked image disagrees with its platform contract.

The verifier decodes each gate's attested configuration against the protected
ranges in verifier/platform_*.json. Those ranges must be the ones the firmware
actually programs, so every range that names a linker symbol is checked
against the ELF (address and size), and every range that names a build macro
is checked against the value passed on the command line.

  check_platform.py IMAGE.elf PLATFORM.json [--macro SLOT_BASE=0xC0000000]
"""
import argparse
import json
import os
import subprocess
import sys


def symbols(elf: str) -> dict[str, tuple[int, int]]:
    nm = os.environ.get("NM", "riscv64-unknown-elf-nm")
    out = subprocess.run([nm, "-S", elf], check=True, capture_output=True, text=True).stdout
    table = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 4:                    # addr size type name
            table[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
    return table


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("platform")
    ap.add_argument("--macro", action="append", default=[],
                    help="NAME=VALUE of a build macro a range refers to")
    a = ap.parse_args()

    with open(a.platform) as f:
        plat = json.load(f)
    macros = {}
    for m in a.macro:
        k, v = m.split("=", 1)
        macros[k] = int(v.rstrip("uU"), 0)
    syms = symbols(a.elf)

    bad = []
    for gate in ("cpu_gate", "io_gate"):
        for name, rng in plat[gate]["protected"].items():
            base, size = int(rng["base"], 16), rng["size"]
            if "symbol" in rng:
                got = syms.get(rng["symbol"])
                if got is None:
                    bad.append(f"{gate}.{name}: symbol {rng['symbol']} not in {a.elf}")
                elif got != (base, size):
                    bad.append(f"{gate}.{name}: {rng['symbol']} is at "
                               f"{got[0]:#x}+{got[1]}, contract says {base:#x}+{size}")
            elif "macro" in rng:
                got = macros.get(rng["macro"])
                if got is None:
                    bad.append(f"{gate}.{name}: macro {rng['macro']} not given")
                elif got != base:
                    bad.append(f"{gate}.{name}: {rng['macro']}={got:#x}, "
                               f"contract says {base:#x}")
    if bad:
        for b in bad:
            print(f"check_platform: {b}", file=sys.stderr)
        return 1
    print(f"check_platform: {os.path.basename(a.elf)} matches {os.path.basename(a.platform)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
