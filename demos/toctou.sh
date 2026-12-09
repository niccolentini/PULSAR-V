#!/usr/bin/env bash
# TOCTOU demo. Two devices differ ONLY in the journal PMP entry:
#   good    = Read-only + LOCKED     -> exploit blocked by hardware
#   toctou  = Read-only + UNLOCKED   -> exploit widens to RW and corrupts journal
# Both look "read-only" to a role-only (property-style) attestation at commit,
# so that scheme ACCEPTS the exploitable device. PULSAR-V attests the full cfg
# (incl. lock bit and mseccfg) at the commit and again at attestation, and
# decodes it, so it REJECTS it.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
Q="qemu-system-riscv32 -machine virt -cpu rv32,smepmp=true -nographic -bios none -kernel"
extract() { sed -n '/-----BEGIN PULSAR-V REPORT-----/,/-----END PULSAR-V REPORT-----/p' | sed '1d;$d'; }

make -C "$ROOT/firmware" >/dev/null 2>&1
make -C "$ROOT/firmware" toctou >/dev/null 2>&1

echo "== run good device =="
timeout 15 $Q "$ROOT/firmware/pulsarv.elf"        | tee /tmp/good.out | grep '\[exploit\]'
sed -n '/BEGIN PULSAR-V REPORT/,/END PULSAR-V REPORT/p' /tmp/good.out | sed '1d;$d' > "$ROOT/spec/golden.json"
echo "== run TOCTOU device =="
timeout 15 $Q "$ROOT/firmware/pulsarv_toctou.elf" | tee /tmp/toc.out  | grep '\[exploit\]'
sed -n '/BEGIN PULSAR-V REPORT/,/END PULSAR-V REPORT/p' /tmp/toc.out | sed '1d;$d' > "$ROOT/spec/toctou.json"

python3 "$ROOT/verifier/enroll.py" "$ROOT/spec/golden.json" --platform "$ROOT/verifier/platform_qemu.json" > "$ROOT/spec/reference_golden.json"

echo
python3 - "$ROOT/spec/golden.json" "$ROOT/spec/toctou.json" <<'PY'
import json, sys
good = json.load(open(sys.argv[1]))
toc  = json.load(open(sys.argv[2]))

def cfg0(r, key):
    return int(r["isolation"][key].split(",")[0], 16) & 0xFF

def roles(r):   # R/W/X of the journal entry at the commit, IGNORING the lock bit
    return cfg0(r, "pmp_config_raw_at_commit") & 0x07

def row(tag, r):
    iso = r["isolation"]
    print(f"{tag:8} cfg0@commit={cfg0(r, 'pmp_config_raw_at_commit'):#04x} "
          f"cfg0@attest={cfg0(r, 'pmp_config_raw'):#04x}  roles@commit={roles(r):#03x}  "
          f"locked={str(iso['pmp_critical_locked']):5}")
print("--- measured isolation state (from the signed raw samples) ---")
row("good", good); row("toctou", toc)

# A role-only (property-style) attestation reports what the region is FOR --
# read-only at the commit -- and nothing about whether that can change.
def coarse(r):
    return "ACCEPT" if roles(r) == roles(good) else "REJECT"
print("\n--- role-only (property-style) attestation verdict ---")
print(f"good  : {coarse(good)}")
print(f"toctou: {coarse(toc)}   <- exploitable device accepted by role-only scheme")
PY

echo
echo "--- PULSAR-V verdict (P3: full cfg + lock + freshness) ---"
V="python3 $ROOT/verifier/pulsar_verifier.py"
echo -n "good  : ";  { $V "$ROOT/spec/golden.json" "$ROOT/spec/reference_golden.json" --profile P3 || true; } | head -1
echo -n "toctou: ";  { $V "$ROOT/spec/toctou.json" "$ROOT/spec/reference_golden.json" --profile P3 || true; } | head -1
echo "  reasons:"
{ $V "$ROOT/spec/toctou.json" "$ROOT/spec/reference_golden.json" --profile P3 || true; } | grep '^  XX' || true
