#!/usr/bin/env bash
# DMA attack demo, in simulation (QEMU).
# Two devices differ ONLY in the IOPU policy for the active-slot region:
#   good     = active slot Read-only to DMA   -> post-commit DMA write DENIED
#   dmaopen  = active slot DMA-writable        -> post-commit DMA write LANDS
# Firmware hash, PMP, and lifecycle evidence are IDENTICAL, so a firmware+CPU
# attestation (P0-P3) accepts both. Only P4 (IOPMP evidence) sees the exposure.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
Q="qemu-system-riscv32 -machine virt -cpu rv32,smepmp=true -nographic -bios none -kernel"
report() { sed -n '/BEGIN PULSAR-V REPORT/,/END PULSAR-V REPORT/p' | sed '1d;$d'; }
V="python3 $ROOT/verifier/pulsar_verifier.py"

make -C "$ROOT/firmware" >/dev/null 2>&1
make -C "$ROOT/firmware" dmaopen >/dev/null 2>&1

echo "== good device =="
timeout 15 $Q "$ROOT/firmware/pulsarv.elf"        | tee /tmp/g.out | grep '\[dma-attack\]'
report < /tmp/g.out > "$ROOT/spec/golden.json"
echo "== dmaopen device =="
timeout 15 $Q "$ROOT/firmware/pulsarv_dmaopen.elf" | tee /tmp/d.out | grep '\[dma-attack\]'
report < /tmp/d.out > "$ROOT/spec/dmaopen.json"

python3 "$ROOT/verifier/enroll.py" "$ROOT/spec/golden.json" --platform "$ROOT/verifier/platform_qemu.json" > "$ROOT/spec/reference_golden.json"
REF="$ROOT/spec/reference_golden.json"

echo
echo "device   P0     P1     P2     P3     P4"
for name in golden dmaopen; do
  row=$(printf '%-8s' "$name")
  for p in P0 P1 P2 P3 P4; do
    if { $V "$ROOT/spec/$name.json" "$REF" --profile $p >/dev/null 2>&1; }; then v=ACCEPT; else v=REJECT; fi
    row="$row $(printf '%-6s' "$v")"
  done
  echo "$row"
done
echo
echo "=== VULNERABILITY: baseline vs PULSAR-V on the DMA-corrupted device ==="
if { $V "$ROOT/spec/dmaopen.json" "$REF" --profile P3 >/dev/null 2>&1; }; then b=ACCEPT; else b=REJECT; fi
if { $V "$ROOT/spec/dmaopen.json" "$REF" --profile P4 >/dev/null 2>&1; }; then p=ACCEPT; else p=REJECT; fi
echo "  baseline (firmware + lifecycle + CPU-side isolation, P3)      : $b   <- vulnerable"
echo "  PULSAR-V (adds commit-bound IOPMP evidence)                   : $p"
echo
echo "dmaopen rejection reason at P4 (PULSAR-V):"
{ $V "$ROOT/spec/dmaopen.json" "$REF" --profile P4 || true; } | grep '^  XX' || true
