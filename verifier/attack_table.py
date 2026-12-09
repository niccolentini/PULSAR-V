#!/usr/bin/env python3
"""
Generate the PULSAR-V attack-coverage matrix (evidence ablation).

Takes a good report and the reference enrolled from it, derives a family of
malicious reports, and runs every report through every evidence profile
P0..P4. Each malicious report is what an HONEST attester would sign on a
device in a bad state: when a gate's configuration is changed, its raw words,
their digest, and the claims the attester derives from them all change
together, exactly as the firmware computes them. The forged report is the one
exception, signed with a key the attester does not hold. So each row is caught
for the state it models, never for an internal inconsistency.

  attack_table.py [--report R.json --reference REF.json]

Defaults are the fixtures in spec/, taken from the defended board run.
"""

from __future__ import annotations
import argparse
import copy
import json
import os

from policy_decode import (IOPMP_WORDS, PMP_WORDS, CpuGate, IoGate,
                           parse_raw, ranges_from_contract, raw_digest)
from pulsar_verifier import Profile, appraise, sign_report

HERE = os.path.dirname(__file__)
SPEC = os.path.join(HERE, "..", "spec")
KEY = b"pulsar-demo-key"
WRONG_KEY = b"attacker-app-key"

PMP_R, PMP_W, PMP_L, PMP_NAPOT = 0x01, 0x02, 0x80, 0x18
IO_ENABLE, IO_LOCK, PERM_R, PERM_W = 0x1, 0x2, 0x1, 0x2


def _fmt(words):
    return ",".join(f"{w:08x}" for w in words)


# ---- truthful re-derivation of a changed gate ----------------------------------

def set_cpu_cfg0(r, ref, at_tc=None, at_ta=None):
    """Replace the journal entry's cfg byte in the T_c and/or T_a sample, and
    re-derive the digest and the attester's claims, as firmware would."""
    iso = r["isolation"]
    for key, dig, cfg0 in (("pmp_config_raw_at_commit", "pmp_config_digest_at_commit", at_tc),
                           ("pmp_config_raw", "pmp_config_digest", at_ta)):
        if cfg0 is None:
            continue
        w = parse_raw(iso[key], PMP_WORDS)
        w[0] = (w[0] & ~0xFF) | cfg0
        iso[key], iso[dig] = _fmt(w), raw_digest(w)
    g = CpuGate.from_words(parse_raw(iso["pmp_config_raw"], PMP_WORDS))
    journal = ranges_from_contract(ref["platform"], "cpu_gate")["journal"]
    imm, writable = g.immutable(journal), g.writable(journal)
    iso["pmp_critical_locked"] = imm
    iso["journal_region_status"] = ("BOOTLOADER_ONLY_WRITE" if imm and not writable
                                    else "APP_WRITABLE")


def set_io_region0(r, ref, at_tc=None, at_ta=None, slot_written=False):
    """Replace (CTRL, PERM0) in the latched and/or live I/O sample, re-derive
    digests and claims, and apply the re-hash the firmware would then take."""
    io, fw = r["iopmp"], r["firmware"]
    for key, dig, val in (("iopmp_config_raw_at_commit", "iopmp_config_digest_at_commit", at_tc),
                          ("iopmp_config_raw", "iopmp_config_digest", at_ta)):
        if val is None:
            continue
        ctrl, perm0 = val
        w = parse_raw(io[key], IOPMP_WORDS)
        w[0], w[4] = ctrl, perm0
        io[key], io[dig] = _fmt(w), raw_digest(w)
    slot = ranges_from_contract(ref["platform"], "io_gate")["active_slot"]
    live = IoGate.from_words(parse_raw(io["iopmp_config_raw"], IOPMP_WORDS))
    commit = IoGate.from_words(parse_raw(io["iopmp_config_raw_at_commit"], IOPMP_WORDS))
    io["enabled"] = live.enabled
    io["active_slot_dma_writable_after_commit"] = live.writable(slot)
    denied_throughout = (not live.writable(slot) and not commit.writable(slot)
                         and live == commit and live.immutable()
                         and io["reset_count"] == io["reset_count_at_commit"])
    fw["image_rehash_required"] = not denied_throughout
    if denied_throughout:
        fw["active_image_hash_recomputed"] = ""
    else:
        fw["active_image_hash_recomputed"] = (
            "f" * 64 if slot_written else fw["active_image_hash"])


# ---- the attacks ------------------------------------------------------------------

def _wrong_image(r, ref):
    r["firmware"]["active_image_hash"] = "e" * 64

def _pending_as_done(r, ref):
    # image/slot/version all match expectation, but the update never committed
    r["lifecycle"]["update_state"] = "VERIFIED"
    r["lifecycle"]["confirmation_status"] = "UNCONFIRMED"

def _journal_replay(r, ref):
    # stale journal spliced under a fresh boot: seq no longer tracks boot_epoch
    r["lifecycle"]["journal_sequence_number"] = 7

def _recovery_hidden(r, ref):
    # silently in recovery on the old image, but claims a clean commit
    r["recovery"]["recovery_mode"] = True
    r["lifecycle"]["update_state"] = "COMMITTED"

def _pmp_unlocked(r, ref):
    # journal entry read-only but never locked, at both ends
    ro_unlocked = PMP_NAPOT | PMP_R
    set_cpu_cfg0(r, ref, at_tc=ro_unlocked, at_ta=ro_unlocked)

def _journal_app_writable(r, ref):
    # journal entry locked, but read-write
    rw_locked = PMP_NAPOT | PMP_R | PMP_W | PMP_L
    set_cpu_cfg0(r, ref, at_tc=rw_locked, at_ta=rw_locked)

def _pmp_toctou(r, ref):
    # read-only but unlocked at the commit, widened afterwards
    set_cpu_cfg0(r, ref, at_tc=PMP_NAPOT | PMP_R, at_ta=PMP_NAPOT | PMP_R | PMP_W)

def _dma_slot_writable(r, ref):
    # the I/O policy leaves the slot DMA-writable, locked, at both ends; the
    # slot is still intact (the device is exposed, not yet written)
    exposed = (IO_ENABLE | IO_LOCK, PERM_R | PERM_W)
    set_io_region0(r, ref, at_tc=exposed, at_ta=exposed)

def _iopmp_toctou(r, ref):
    # protected but unlocked at the commit, reopened afterwards and written
    set_io_region0(r, ref, at_tc=(IO_ENABLE, PERM_R),
                   at_ta=(IO_ENABLE, PERM_R | PERM_W), slot_written=True)

def _forged_report(r, ref):
    # compromised app fakes a rosy report but lacks the trusted signing key
    pass  # no state change; it is signed with WRONG_KEY below


ATTACKS = [
    ("baseline (good report)", lambda r, ref: None, KEY),
    ("forged report (app key)", _forged_report,        WRONG_KEY),
    ("wrong active image",     _wrong_image,           KEY),
    ("pending update as done", _pending_as_done,       KEY),
    ("journal replay/splice",  _journal_replay,        KEY),
    ("recovery boot hidden",   _recovery_hidden,       KEY),
    ("PMP left unlocked",      _pmp_unlocked,          KEY),
    ("journal app-writable",   _journal_app_writable,  KEY),
    ("PMP TOCTOU (unlocked)",  _pmp_toctou,            KEY),
    ("DMA-writable slot",      _dma_slot_writable,     KEY),
    ("IOPMP TOCTOU (post-commit)", _iopmp_toctou,      KEY),
]

PROFILES = [Profile.P0_HASH_ONLY, Profile.P1_SLOT_VERSION,
            Profile.P2_LIFECYCLE, Profile.P3_ISOLATION, Profile.P4_IOPMP]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default=os.path.join(SPEC, "report.example.json"))
    ap.add_argument("--reference", default=os.path.join(SPEC, "reference_policy.example.json"))
    ap.add_argument("--why", action="store_true",
                    help="also print the failing checks at P4 for each row")
    a = ap.parse_args()
    with open(a.report) as f:
        good = json.load(f)
    with open(a.reference) as f:
        ref = json.load(f)
    ref["issued_nonce"] = good["nonce"]

    col_w = 28
    header = "attack".ljust(col_w) + "".join(p.value.center(8) for p in PROFILES)
    print(header)
    print("-" * len(header))

    ok = True
    for label, mutate, key in ATTACKS:
        rep = copy.deepcopy(good)
        mutate(rep, ref)
        rep["signature"] = sign_report(rep, key)  # the attester signs truthfully

        row = label.ljust(col_w)
        for prof in PROFILES:
            res = appraise(rep, ref, prof, KEY)  # verifier always uses trusted KEY
            if label.startswith("baseline"):
                cell = "OK" if res.accepted else "FAIL!"
                ok &= res.accepted
            else:
                cell = "detect" if not res.accepted else "MISS"
            row += cell.center(8)
        print(row)
        if a.why and not label.startswith("baseline"):
            fails = appraise(rep, ref, Profile.P4_IOPMP, KEY).failures
            print(" " * col_w + "  P4 fails: " + ", ".join(c.check_id for c in fails))

    print("\nlegend: OK=good report accepted | detect=attack rejected | "
          "MISS=attack slipped through")
    print("rows 'PMP left unlocked' .. 'PMP TOCTOU' need P3 (CPU-side isolation); "
          "'DMA-writable slot' and 'IOPMP TOCTOU' need P4.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
