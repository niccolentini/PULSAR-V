#!/usr/bin/env bash
# End-to-end PULSAR-V loop: build firmware -> run in QEMU -> capture the signed
# report -> enroll a reference from it -> verify. Proves device->verifier path.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/spec/device_report.json"
REF="$ROOT/spec/reference_device.json"

echo "== build firmware =="
make -C "$ROOT/firmware" >/dev/null

echo "== run QEMU, capture report =="
RAW="$(timeout 15 qemu-system-riscv32 -machine virt -cpu rv32,smepmp=true -nographic -bios none \
        -kernel "$ROOT/firmware/pulsarv.elf")"
echo "$RAW" | sed -n '/-----BEGIN PULSAR-V REPORT-----/,/-----END PULSAR-V REPORT-----/p' \
    | sed '1d;$d' > "$OUT"
echo "captured $(wc -l < "$OUT") lines -> $OUT"

echo "== enroll reference from golden report =="
python3 "$ROOT/verifier/enroll.py" "$OUT" --platform "$ROOT/verifier/platform_qemu.json" > "$REF"

echo "== verify (P4) =="
python3 "$ROOT/verifier/pulsar_verifier.py" "$OUT" "$REF" --profile P4
