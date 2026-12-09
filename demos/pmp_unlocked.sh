#!/usr/bin/env bash
# PMP demo: live PMP state drives the attestation verdict.
# 1) strong firmware = journal PMP entry read-only + LOCKED -> golden reference
# 2) weak firmware   = journal PMP entry writable + UNLOCKED
# The only change is the CPU isolation configuration. The verifier decodes the
# weak device's raw PMP registers, finds the journal writable and its entry
# unlocked, and REJECTs it at P3 (the "PMP left unlocked" attack).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
Q="qemu-system-riscv32 -machine virt -cpu rv32,smepmp=true -nographic -bios none -kernel"
extract() { sed -n '/-----BEGIN PULSAR-V REPORT-----/,/-----END PULSAR-V REPORT-----/p' | sed '1d;$d'; }

make -C "$ROOT/firmware" >/dev/null 2>&1
make -C "$ROOT/firmware" weak >/dev/null 2>&1

timeout 15 $Q "$ROOT/firmware/pulsarv.elf"      | extract > "$ROOT/spec/golden.json"
timeout 15 $Q "$ROOT/firmware/pulsarv_weak.elf" | extract > "$ROOT/spec/weak.json"

python3 "$ROOT/verifier/enroll.py" "$ROOT/spec/golden.json" --platform "$ROOT/verifier/platform_qemu.json" > "$ROOT/spec/reference_golden.json"

echo "--- measured PMP state ---"
python3 - "$ROOT/spec/golden.json" "$ROOT/spec/weak.json" <<'PY'
import json, sys
for tag, path in (("strong(locked)", sys.argv[1]), ("weak(unlocked)", sys.argv[2])):
    r = json.load(open(path))
    print(f"{tag:16} pmp_digest={r['isolation']['pmp_config_digest'][:16]}...  "
          f"journal_status={r['isolation']['journal_region_status']}")
PY

echo
echo "=== verify STRONG device against golden reference ==="
python3 "$ROOT/verifier/pulsar_verifier.py" "$ROOT/spec/golden.json" "$ROOT/spec/reference_golden.json" --profile P3 | head -1

echo
echo "=== verify WEAK device against SAME golden reference (expect REJECT at P3) ==="
python3 "$ROOT/verifier/pulsar_verifier.py" "$ROOT/spec/weak.json" "$ROOT/spec/reference_golden.json" --profile P3 || true
