#!/usr/bin/env python3
"""Enrollment: derive a reference policy from a trusted 'golden' device report.

In deployment the operator captures a known-good report once (first boot / lab
provisioning) and freezes its measured values as the appraisal baseline. Later
reports are checked against it. Here we project the report into the
reference-policy shape the verifier expects.

Two inputs are NOT taken from the report, because the report is what is being
appraised:
  --platform  the platform contract (platform_*.json): which address ranges
              are update-critical, per gate. The verifier decodes every
              isolation sample against these ranges.
  --permit    a protected I/O range the deployment legitimately leaves
              reachable by the external master (e.g. active_slot). Omitted,
              every exposure rejects.

  enroll.py report.json --platform verifier/platform_zcu102.json [--permit active_slot]
"""
import argparse
import json
import sys


def enroll(report: dict, platform: dict, permit: list[str] | None = None) -> dict:
    fw = report["firmware"]
    io_ranges = set(platform["io_gate"]["protected"])
    for name in permit or ():
        if name not in io_ranges:
            raise SystemExit(f"--permit {name}: not a protected I/O range "
                             f"(have: {', '.join(sorted(io_ranges))})")
    ref = {
        "_comment": "auto-derived from a trusted golden device report (enroll.py)",
        "platform": platform,
        "expected_device_id": report["device_id"],
        "issued_nonce": report["nonce"],
        "trusted_bootloader_hashes": [report["boot"]["bootloader_hash"]],
        "trusted_attestation_code_hashes": [report["boot"]["attestation_code_hash"]],
        "expected_active_slot": fw["active_slot"],
        "expected_active_image_hash": fw["active_image_hash"],
        "expected_active_version": fw["active_version"],
        "expected_manifest_digest": report["lifecycle"]["manifest_digest"],
        "min_allowed_version": fw["active_version"],
        "expected_isolation": {
            "pmp_config_digest": report["isolation"]["pmp_config_digest"],
        },
        "expected_iopmp": {
            "iopmp_config_digest": report["iopmp"]["iopmp_config_digest"],
            "require_enabled": True,
        },
    }
    if permit:
        ref["expected_iopmp"]["permitted_exposures"] = sorted(permit)
    return ref


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("report", nargs="?", default="/dev/stdin")
    ap.add_argument("--platform", required=True, help="platform contract JSON")
    ap.add_argument("--permit", action="append", default=[],
                    help="protected I/O range declared legitimately exposed")
    a = ap.parse_args()
    with open(a.report) as f:
        report = json.load(f)
    with open(a.platform) as f:
        platform = json.load(f)
    json.dump(enroll(report, platform, a.permit), sys.stdout, indent=2)
    print()
