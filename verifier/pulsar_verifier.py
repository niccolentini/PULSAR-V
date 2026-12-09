#!/usr/bin/env python3
"""
PULSAR-V remote verifier (reference implementation).

Design intent
-------------
The verifier turns the "lifecycle + isolation" evidence into a deterministic
appraisal policy. Every check is tagged with an EVIDENCE GROUP so the same
policy engine can be run at each evidence profile (P0..P4). Running one
malicious report through every profile gives the attack-coverage table
(verifier/attack_table.py).

Groups
------
  BASE : signature, device identity, freshness (always on)
  P0   : firmware image hash only            (hash-only attestation)
  P1   : + active slot + version             (slot/version aware)
  P2   : + lifecycle / rollback / recovery   (lifecycle aware)
  P3   : + PMP/ePMP isolation state          (CPU-side isolation, prior art)
  P4   : + update-bound I/O policy           (this work)

Isolation evidence is appraised by DECODING it: the report carries each gate's
raw register words, and policy_decode.py turns them into write access and
immutability for every protected range named by the platform contract
(platform_*.json, embedded in the reference). Digests pin the words to the
enrolled configuration; the attester's own flags are cross-checked against
the decoding, and a report that contradicts its own configuration is
rejected.

Signature note
--------------
HMAC-SHA256 over the canonical claims stands in for a signature, so the
verifier runs on the standard library alone. A deployment would use an
asymmetric signature (e.g. Ed25519 with COSE/EAT); the check id ("sig.valid")
and its placement stay the same.
"""

from __future__ import annotations
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from policy_decode import (IOPMP_WORDS, PMP_WORDS, CpuGate, IoGate,
                           Unsupported, parse_raw, ranges_from_contract,
                           raw_digest)


# ---- evidence profiles -----------------------------------------------------

class Profile(str, Enum):
    P0_HASH_ONLY = "P0"
    P1_SLOT_VERSION = "P1"
    P2_LIFECYCLE = "P2"
    P3_ISOLATION = "P3"
    P4_IOPMP = "P4"


# which groups are active at each profile (BASE is always active)
_PROFILE_GROUPS: dict[Profile, set[str]] = {
    Profile.P0_HASH_ONLY:   {"BASE", "P0"},
    Profile.P1_SLOT_VERSION: {"BASE", "P0", "P1"},
    Profile.P2_LIFECYCLE:   {"BASE", "P0", "P1", "P2"},
    Profile.P3_ISOLATION:   {"BASE", "P0", "P1", "P2", "P3"},
    Profile.P4_IOPMP:       {"BASE", "P0", "P1", "P2", "P3", "P4"},
}


# ---- results ---------------------------------------------------------------

@dataclass
class CheckResult:
    check_id: str
    group: str
    passed: bool
    detail: str = ""


@dataclass
class Appraisal:
    profile: Profile
    accepted: bool
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def failures(self) -> list[CheckResult]:
        return [c for c in self.checks if not c.passed]


# ---- signature (placeholder) ----------------------------------------------

# To-be-signed field order. MUST stay identical to firmware/report.c report_tbs().
# Values are stringified (bool -> true/false, int -> decimal) and joined by "\n".
# This decouples the signature from JSON key ordering (COSE-style: sign the
# serialized structure, not a re-derived one). Migrate to COSE/EAT + Ed25519 later.
TBS_FIELDS: list[str] = [
    "profile", "device_id", "nonce", "boot_epoch",
    "boot.boot_rom_id", "boot.bootloader_hash", "boot.attestation_code_hash",
    "boot.secure_boot_result",
    "firmware.active_slot", "firmware.active_image_hash", "firmware.active_version",
    "firmware.previous_slot", "firmware.previous_image_hash", "firmware.previous_version",
    "lifecycle.transaction_id", "lifecycle.manifest_digest", "lifecycle.update_state",
    "lifecycle.confirmation_status", "lifecycle.boot_attempt_counter",
    "lifecycle.journal_sequence_number", "lifecycle.journal_digest", "lifecycle.failure_code",
    "rollback.rollback_counter_before", "rollback.rollback_counter_after",
    "rollback.min_allowed_version", "rollback.rollback_policy",
    "isolation.pmp_present", "isolation.epmp_present",
    "isolation.pmp_config_raw", "isolation.pmp_config_digest",
    "isolation.pmp_config_raw_at_commit", "isolation.pmp_config_digest_at_commit",
    "isolation.pmp_critical_locked", "isolation.journal_region_status",
    "iopmp.present", "iopmp.enabled",
    "iopmp.iopmp_config_raw", "iopmp.iopmp_config_digest",
    "iopmp.iopmp_config_raw_at_commit", "iopmp.iopmp_config_digest_at_commit",
    "iopmp.active_slot_dma_writable_after_commit",
    "iopmp.reset_count_at_commit", "iopmp.reset_count",
    "firmware.image_rehash_required", "firmware.active_image_hash_recomputed",
    "recovery.recovery_mode", "recovery.degraded_mode", "recovery.fallback_slot_allowed",
]


def _tbs_value(v: Any) -> str:
    if isinstance(v, bool):          # bool before int (bool subclasses int)
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    return str(v)


def _lookup(report: dict[str, Any], path: str) -> Any:
    node: Any = report
    for part in path.split("."):
        node = node[part]
    return node


def canonical_claims_bytes(report: dict[str, Any]) -> bytes:
    """Fixed-order TBS byte string, matching firmware report_tbs()."""
    return "\n".join(_tbs_value(_lookup(report, p)) for p in TBS_FIELDS).encode()


def sign_report(report: dict[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical_claims_bytes(report), hashlib.sha256).hexdigest()


# ---- the policy engine -----------------------------------------------------

# a check is: id, group, predicate(report, ref) -> (passed, detail)
Check = tuple[str, str, Callable[[dict, dict], tuple[bool, str]]]


def _eq(actual, expected, label) -> tuple[bool, str]:
    ok = actual == expected
    return ok, "" if ok else f"{label}: got {actual!r}, expected {expected!r}"


def build_checks(attestation_key: bytes) -> list[Check]:
    """The full ordered check list. Group tags gate them per profile."""

    def c_sig(rep, ref):
        expect = sign_report(rep, attestation_key)
        return _eq(rep.get("signature"), expect, "signature")

    def c_device(rep, ref):
        return _eq(rep.get("device_id"), ref["expected_device_id"], "device_id")

    def c_nonce(rep, ref):
        return _eq(rep.get("nonce"), ref["issued_nonce"], "nonce/freshness")

    def c_bootloader(rep, ref):
        h = rep["boot"]["bootloader_hash"]
        ok = h in ref["trusted_bootloader_hashes"]
        return ok, "" if ok else f"bootloader_hash {h!r} not in trusted set"

    def c_attestcode(rep, ref):
        h = rep["boot"]["attestation_code_hash"]
        ok = h in ref["trusted_attestation_code_hashes"]
        return ok, "" if ok else f"attestation_code_hash {h!r} not trusted"

    # P0: firmware image hash
    def c_active_hash(rep, ref):
        return _eq(rep["firmware"]["active_image_hash"],
                   ref["expected_active_image_hash"], "active_image_hash")

    # P1: slot + version
    def c_active_slot(rep, ref):
        return _eq(rep["firmware"]["active_slot"],
                   ref["expected_active_slot"], "active_slot")

    def c_active_version(rep, ref):
        return _eq(rep["firmware"]["active_version"],
                   ref["expected_active_version"], "active_version")

    # P2: lifecycle / rollback / recovery
    def c_committed(rep, ref):
        return _eq(rep["lifecycle"]["update_state"], "COMMITTED", "update_state")

    def c_confirmed(rep, ref):
        return _eq(rep["lifecycle"]["confirmation_status"], "CONFIRMED",
                   "confirmation_status")

    def c_manifest(rep, ref):
        return _eq(rep["lifecycle"]["manifest_digest"],
                   ref["expected_manifest_digest"], "manifest_digest")

    def c_rollback_advanced(rep, ref):
        rb = rep["rollback"]
        ok = (rb["rollback_counter_after"] >= ref["min_allowed_version"]
              and rb["rollback_counter_after"] >= rb["rollback_counter_before"])
        return ok, "" if ok else (
            f"rollback counter {rb['rollback_counter_before']}->"
            f"{rb['rollback_counter_after']} vs min {ref['min_allowed_version']}")

    def c_version_matches_counter(rep, ref):
        # active version cannot exceed the committed rollback counter
        ok = rep["firmware"]["active_version"] <= rep["rollback"]["rollback_counter_after"]
        return ok, "" if ok else "active_version above committed rollback_counter"

    def c_recovery_not_hidden(rep, ref):
        # if recovery/degraded, report must not claim a clean COMMITTED success
        rec = rep["recovery"]
        if rec["recovery_mode"] or rec["degraded_mode"]:
            ok = rep["lifecycle"]["update_state"] != "COMMITTED"
            return ok, "" if ok else "recovery/degraded boot masqueraded as COMMITTED"
        return True, ""

    def c_journal_consistent(rep, ref):
        ok = rep["lifecycle"]["journal_sequence_number"] == rep["boot_epoch"]
        return ok, "" if ok else "journal_sequence_number != boot_epoch"

    # ---- decoding helpers ------------------------------------------------
    # Every isolation check below works on the DECODED configuration. The raw
    # words are signed; their digests pin them to the enrolled configuration.

    def _cpu(rep, key):
        return CpuGate.from_words(parse_raw(rep["isolation"][key], PMP_WORDS))

    def _io(rep, key):
        return IoGate.from_words(parse_raw(rep["iopmp"][key], IOPMP_WORDS))

    def _ranges(ref, gate):
        return ranges_from_contract(ref["platform"], gate)

    def _decoded(pred):
        """Run a decoding predicate; an unmodelled configuration fails it."""
        def run(rep, ref):
            try:
                return pred(rep, ref)
            except Unsupported as e:
                return False, f"configuration outside the decoder's contract: {e}"
            except ValueError as e:
                return False, f"malformed raw sample: {e}"
        return run

    # P3: CPU gate (prior-art isolation evidence, reimplemented)
    @_decoded
    def c_iso_raw_bound(rep, ref):
        iso = rep["isolation"]
        for raw, dig in (("pmp_config_raw", "pmp_config_digest"),
                         ("pmp_config_raw_at_commit", "pmp_config_digest_at_commit")):
            got = raw_digest(parse_raw(iso[raw], PMP_WORDS))
            if got != iso[dig]:
                return False, f"isolation.{dig} is not the digest of isolation.{raw}"
        return True, ""

    def c_iso_digests(rep, ref):
        return _eq(rep["isolation"]["pmp_config_digest"],
                   ref["expected_isolation"]["pmp_config_digest"],
                   "isolation.pmp_config_digest")

    @_decoded
    def c_iso_denies(rep, ref):
        g = _cpu(rep, "pmp_config_raw")
        open_ = [n for n, r in _ranges(ref, "cpu_gate").items() if g.writable(r)]
        return (not open_), ("" if not open_ else
                             f"decoded CPU gate lets M-mode code write: {', '.join(open_)}")

    @_decoded
    def c_critical_locked(rep, ref):
        g = _cpu(rep, "pmp_config_raw")
        mutable = [n for n, r in _ranges(ref, "cpu_gate").items() if not g.immutable(r)]
        return (not mutable), ("" if not mutable else
                               f"decoded CPU gate can still be reconfigured over: "
                               f"{', '.join(mutable)} (unlocked entry or mseccfg.RLB)")

    @_decoded
    def c_iso_claims(rep, ref):
        """The attester's own claims must agree with its configuration."""
        g = _cpu(rep, "pmp_config_raw")
        journal = _ranges(ref, "cpu_gate")["journal"]
        imm, writable = g.immutable(journal), g.writable(journal)
        iso = rep["isolation"]
        if bool(iso["pmp_critical_locked"]) != imm:
            return False, (f"pmp_critical_locked={iso['pmp_critical_locked']} but the "
                           f"decoded configuration says immutable={imm}")
        status = "BOOTLOADER_ONLY_WRITE" if (imm and not writable) else "APP_WRITABLE"
        if iso["journal_region_status"] != status:
            return False, (f"journal_region_status={iso['journal_region_status']!r} "
                           f"but the decoded configuration says {status!r}")
        return True, ""

    @_decoded
    def c_no_toctou(rep, ref):
        iso = rep["isolation"]
        a = parse_raw(iso["pmp_config_raw"], PMP_WORDS)
        c = parse_raw(iso["pmp_config_raw_at_commit"], PMP_WORDS)
        return (a == c), ("" if a == c else
                          "CPU gate configuration changed between commit and attestation")

    # P4: I/O gate (this work)
    @_decoded
    def c_iopmp_raw_bound(rep, ref):
        io = rep["iopmp"]
        for raw, dig in (("iopmp_config_raw", "iopmp_config_digest"),
                         ("iopmp_config_raw_at_commit", "iopmp_config_digest_at_commit")):
            got = raw_digest(parse_raw(io[raw], IOPMP_WORDS))
            if got != io[dig]:
                return False, f"iopmp.{dig} is not the digest of iopmp.{raw}"
        return True, ""

    @_decoded
    def c_iopmp(rep, ref):
        """Check (1), match: the enrolled configuration, and one that denies
        the external master every protected range.

        Exposure of an update-critical region to an unmediated master is a
        violation BY DEFAULT, but a deployment may have a legitimate reason
        for one (a DMA-driven flash controller that must reach the slot, say).
        Such an exposure is declared by range name in the reference, so the
        verifier appraises the deployment's own declared policy. An undeclared
        exposure still rejects. This is only well defined because P4 is
        cumulative over P2, whose `lc.committed` pins update_state to
        COMMITTED: a region legitimately open while the NEXT image is staged
        belongs to a device in a different lifecycle state."""
        exp, io = ref["expected_iopmp"], rep["iopmp"]
        if exp.get("require_enabled") and not (io.get("present") and io.get("enabled")):
            return False, "iopmp not present/enabled"
        ok, detail = _eq(io["iopmp_config_digest"], exp["iopmp_config_digest"],
                         "iopmp_config_digest")
        if not ok:
            return ok, detail
        g = _io(rep, "iopmp_config_raw")
        permitted = set(exp.get("permitted_exposures", ()))
        exposed = [n for n, r in _ranges(ref, "io_gate").items() if g.writable(r)]
        undeclared = [n for n in exposed if n not in permitted]
        if undeclared:
            return False, (f"decoded I/O gate lets the external master write: "
                           f"{', '.join(undeclared)} (not declared in the reference)")
        if exposed:
            return True, "declared exposures accepted: " + ", ".join(exposed)
        return True, ""

    @_decoded
    def c_iopmp_immutable(rep, ref):
        """Check (3), immutability of the I/O gate at T_a."""
        ok = _io(rep, "iopmp_config_raw").immutable()
        return ok, "" if ok else "I/O gate is not locked, so its policy can change without a reset"

    @_decoded
    def c_iopmp_no_toctou(rep, ref):
        """Check (2), freshness: the configuration the gate latched at T_c
        is the one in force at T_a."""
        io = rep["iopmp"]
        a = parse_raw(io["iopmp_config_raw"], IOPMP_WORDS)
        c = parse_raw(io["iopmp_config_raw_at_commit"], IOPMP_WORDS)
        return (a == c), ("" if a == c else
                          "I/O gate configuration changed between commit and attestation "
                          "(its latched commit-time bank differs from the live one)")

    def c_no_reset_in_window(rep, ref):
        """Check (4), continuity. A reset inside the commit->attestation
        window clears the gate's LOCK, which would let an adversary unlock,
        reconfigure, write, restore and re-lock while both config snapshots
        still agree. See hw/tb_reset_window.vhd, which demonstrates the
        escape and then catches it."""
        io = rep["iopmp"]
        ok = io["reset_count"] == io["reset_count_at_commit"]
        return ok, "" if ok else (
            f"device reset inside the commit->attestation window "
            f"(count {io['reset_count_at_commit']} -> {io['reset_count']}); "
            f"a reset clears the I/O gate's lock, so immutability did not hold "
            f"across the window")

    @_decoded
    def c_iopmp_claims(rep, ref):
        """The attester's own claims must agree with its configuration."""
        io = rep["iopmp"]
        g = _io(rep, "iopmp_config_raw")
        slot = _ranges(ref, "io_gate")["active_slot"]
        if bool(io["enabled"]) != g.enabled:
            return False, f"iopmp.enabled={io['enabled']} but CTRL.ENABLE={g.enabled}"
        writable = g.writable(slot)
        if bool(io["active_slot_dma_writable_after_commit"]) != writable:
            return False, (f"active_slot_dma_writable_after_commit="
                           f"{io['active_slot_dma_writable_after_commit']} but the "
                           f"decoded configuration says writable={writable}")
        return True, ""

    @_decoded
    def c_rehash_when_exposed(rep, ref):
        """Policy evidence as the trigger for an O(n) integrity check.

        Re-hashing is linear in image size, so paying it on every attestation
        discards the advantage of constant-cost policy evidence. It is only
        *needed* where the evidence does not prove the slot was denied to the
        external master throughout W, i.e. unless checks (1)-(4) all hold on
        the decoded samples: denied at T_a and at T_c, unchanged, locked, and
        no reset in between. The verifier derives that obligation itself, so
        a device cannot skip the re-hash by claiming it was unnecessary. A
        device may re-hash when not obliged (a conservative attester); the
        result must then still match.

          - denied throughout W -> the digest recorded at T_c settles
            integrity, no re-hash required, cost stays O(1);
          - otherwise -> the re-hash is required and must match the recorded
            digest; if the exposure is also undeclared, iopmp.dma_safe has
            already rejected on policy alone.
        """
        io, fw = rep["iopmp"], rep["firmware"]
        slot = _ranges(ref, "io_gate")["active_slot"]
        live, commit = _io(rep, "iopmp_config_raw"), _io(rep, "iopmp_config_raw_at_commit")
        denied_throughout = (
            not live.writable(slot) and not commit.writable(slot)
            and live == commit and live.immutable()
            and io["reset_count"] == io["reset_count_at_commit"])
        required = not denied_throughout
        claimed = bool(fw.get("image_rehash_required"))
        recomputed = fw.get("active_image_hash_recomputed") or ""

        if required and not claimed:
            return False, ("the attested I/O policy does not prove the slot was "
                           "denied throughout the window, yet the device claims "
                           "no re-hash was required")
        if not claimed:
            return True, "slot denied throughout the window; recorded digest suffices (O(1))"
        if not recomputed:
            return False, ("a re-hash is claimed but the report carries none, so "
                           "the slot's integrity cannot be established")
        if recomputed != fw["active_image_hash"]:
            return False, ("the slot's contents changed since the commit: the "
                           "re-hash does not match the recorded digest")
        return True, ("re-hash confirms the slot is intact"
                      if required else "re-hash (not required) matches")

    return [
        ("sig.valid",              "BASE", c_sig),
        ("device.expected",        "BASE", c_device),
        ("nonce.fresh",            "BASE", c_nonce),
        ("boot.bootloader",        "BASE", c_bootloader),
        ("boot.attest_code",       "BASE", c_attestcode),
        ("fw.active_hash",         "P0",   c_active_hash),
        ("fw.active_slot",         "P1",   c_active_slot),
        ("fw.active_version",      "P1",   c_active_version),
        ("lc.committed",           "P2",   c_committed),
        ("lc.confirmed",           "P2",   c_confirmed),
        ("lc.manifest",            "P2",   c_manifest),
        ("lc.rollback_advanced",   "P2",   c_rollback_advanced),
        ("lc.version_vs_counter",  "P2",   c_version_matches_counter),
        ("lc.recovery_not_hidden", "P2",   c_recovery_not_hidden),
        ("lc.journal_consistent",  "P2",   c_journal_consistent),
        ("iso.raw_bound",          "P3",   c_iso_raw_bound),
        ("iso.digests",            "P3",   c_iso_digests),
        ("iso.denies",             "P3",   c_iso_denies),
        ("iso.critical_locked",    "P3",   c_critical_locked),
        ("iso.no_toctou",          "P3",   c_no_toctou),
        ("iso.claims_consistent",  "P3",   c_iso_claims),
        ("iopmp.raw_bound",        "P4",   c_iopmp_raw_bound),
        ("iopmp.dma_safe",         "P4",   c_iopmp),
        ("iopmp.no_toctou",        "P4",   c_iopmp_no_toctou),
        ("iopmp.immutable",        "P4",   c_iopmp_immutable),
        ("iopmp.no_reset_in_window", "P4", c_no_reset_in_window),
        ("iopmp.claims_consistent", "P4",  c_iopmp_claims),
        ("image.rehash_when_exposed", "P4", c_rehash_when_exposed),
    ]


def appraise(report: dict, reference: dict, profile: Profile,
             attestation_key: bytes) -> Appraisal:
    active_groups = _PROFILE_GROUPS[profile]
    checks = build_checks(attestation_key)
    results: list[CheckResult] = []
    for cid, group, pred in checks:
        if group not in active_groups:
            continue
        try:
            passed, detail = pred(report, reference)
        except (KeyError, TypeError) as e:
            passed, detail = False, f"missing/invalid field: {e}"
        results.append(CheckResult(cid, group, passed, detail))
    accepted = all(r.passed for r in results)
    return Appraisal(profile=profile, accepted=accepted, checks=results)


# ---- cli -------------------------------------------------------------------

if __name__ == "__main__":
    import argparse
    import sys

    ap = argparse.ArgumentParser(description="PULSAR-V verifier")
    ap.add_argument("report", help="attestation report JSON")
    ap.add_argument("reference", help="reference policy JSON")
    ap.add_argument("--profile", default="P4",
                    choices=[p.value for p in Profile])
    ap.add_argument("--nonce", default=None,
                    help="the challenge this verifier issued for this session; "
                         "overrides issued_nonce in the reference policy")
    ap.add_argument("--key", default="pulsar-demo-key",
                    help="HMAC key (placeholder for Ed25519)")
    ap.add_argument("--resign", action="store_true",
                    help="re-sign the report with --key before appraising "
                         "(convenience for hand-written good fixtures)")
    args = ap.parse_args()

    with open(args.report) as f:
        report = json.load(f)
    with open(args.reference) as f:
        reference = json.load(f)
    key = args.key.encode()

    # A nonce is a per-session challenge, not a property of the enrolled
    # golden reference: the verifier appraises the report against the nonce it
    # issued for THIS exchange. Without this, every run would have to reuse one
    # baked-in value and freshness would be untestable.
    if args.nonce:
        reference["issued_nonce"] = args.nonce

    if args.resign:
        report["signature"] = sign_report(report, key)

    result = appraise(report, reference, Profile(args.profile), key)
    verdict = "ACCEPT" if result.accepted else "REJECT"
    print(f"[{result.profile.value}] {verdict}")
    for c in result.checks:
        mark = "ok " if c.passed else "XX "
        line = f"  {mark}{c.check_id}"
        if c.detail:
            line += f"  -- {c.detail}"
        print(line)
    sys.exit(0 if result.accepted else 1)
