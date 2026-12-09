#!/usr/bin/env python3
"""Board campaigns: flash, run every scenario, enrol, appraise, summarise.

Runs every campaign in one pass and powers the board off at the end, even on
failure.

Scenarios
  d  defended        slot protected + locked; the external write is blocked
  x  exposed         slot left DMA-writable but NO write is issued
                     (image intact, device must still be rejected)
  o  open            slot left DMA-writable; the external write lands
  t  toctou          protected (unlocked) at commit, reopened after; the write lands
  r  tidied          open and unlocked at commit; the write lands; the gate is
                     restored and locked before T_a (only freshness can see it)
  y  tidied, no write the same without the write (intact image, still rejected)

Each campaign is appraised on its own, as an operator would: a strict
reference is enrolled from that campaign's defended run and every run is
appraised against it at P0..P4; a reference DECLARING the slot exposure is
enrolled from its exposed run and the exposed and open runs are appraised
against that. The raw consoles of every run are kept next to its report.

  python3 scripts/board_session.py --campaigns 5 --bit hw/.../pulsarv_zcu102_top.bit

Every run needs its own bitstream load: the firmware presents its scenario
menu once per PL reset, and re-flashing also power-cycles the board, which
recovers the PS after a blocked write faults U-Boot (expected when defended).
"""
import argparse
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Lab-specific helpers, not part of this repository:
#   PULSARV_FLASH      a script that power-cycles the board and loads a .bit
#                      over PCAP from U-Boot (argument: the .bit path)
#   PULSARV_POWER_OFF  a shell script that powers the board off
# The keep-alive file tells an external watchdog the board is in use.
FLASH_HELPER = os.environ.get("PULSARV_FLASH")
RELAY_OFF = os.environ.get("PULSARV_POWER_OFF")
KEEPALIVE = pathlib.Path(os.environ.get("PULSARV_KEEPALIVE", "/tmp/board_keepalive"))
PLATFORM = ROOT / "verifier/platform_zcu102.json"
VERIFIER = ROOT / "verifier/pulsar_verifier.py"
ENROLL = ROOT / "verifier/enroll.py"

# scenario -> (firmware menu key, board_run.py args, human label)
SCENARIOS = [
    ("d", "d", [],              "defended"),
    ("x", "o", ["--no-attack"], "exposed (no write issued)"),
    ("o", "o", [],              "open"),
    ("t", "t", [],              "toctou"),
    ("r", "r", [],              "tidied"),
    ("y", "r", ["--no-attack"], "tidied (no write issued)"),
]
PROFILES = ["P0", "P1", "P2", "P3", "P4"]

COST_RE = re.compile(r"\[cost\] (\S+)=(\d+) cycles")
POLL_RE = re.compile(r"\[window\] poll_iterations=(\d+) poll_cycles=(\d+)")
EDGE_RE = re.compile(r"\[window\] first_byte_changed=(\d)(?: at_cycle=(\d+))? "
                     r"last_byte_changed=(\d)(?: at_cycle=(\d+))?")


def run(cmd, **kw):
    print(f"### $ {' '.join(str(c) for c in cmd)}", flush=True)
    return subprocess.run(cmd, **kw)


def parse_console(text: str) -> dict:
    """Cycle counts and window timing from a run's raw PL console."""
    out: dict = {"cost": {}}
    for k, v in COST_RE.findall(text):
        out["cost"][k] = int(v)
    m = POLL_RE.search(text)
    if m:
        out["poll_iterations"], out["poll_cycles"] = int(m[1]), int(m[2])
    m = EDGE_RE.search(text)
    if m:
        out["first_changed"] = m[1] == "1"
        out["first_at"] = int(m[2]) if m[2] else None
        out["last_changed"] = m[3] == "1"
        out["last_at"] = int(m[4]) if m[4] else None
    return out


def appraise(report: pathlib.Path, ref: pathlib.Path, prof: str, nonce: str):
    v = subprocess.run([sys.executable, str(VERIFIER), str(report), str(ref),
                        "--profile", prof, "--nonce", nonce],
                       capture_output=True, text=True)
    fails = [ln.strip()[3:].split("  --")[0].strip()
             for ln in v.stdout.splitlines() if ln.strip().startswith("XX")]
    return ("ACCEPT" if v.returncode == 0 else "REJECT"), fails


def enroll(src: pathlib.Path, dst: pathlib.Path, permit: str | None = None) -> bool:
    cmd = [sys.executable, str(ENROLL), str(src), "--platform", str(PLATFORM)]
    if permit:
        cmd += ["--permit", permit]
    with open(dst, "w") as fh:
        return run(cmd, stdout=fh).returncode == 0


def one_campaign(out: pathlib.Path, bit: str) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    runs: dict[str, dict] = {}
    for key, menu, extra, label in SCENARIOS:
        KEEPALIVE.touch()
        path = out / f"session_{key}.json"
        # One retry: the host's TFTP interface only comes up once the board's
        # PHY gives it carrier, and U-Boot can ask before it has an address.
        flashed = False
        for attempt in (1, 2):
            print(f"### flashing for scenario {key} ({label}), attempt {attempt}")
            if run([sys.executable, FLASH_HELPER, bit]).returncode == 0:
                flashed = True
                break
        if not flashed:
            print(f"### FLASH FAILED before scenario {key}", file=sys.stderr)
            continue
        KEEPALIVE.touch()
        r = run([sys.executable, str(ROOT / "scripts/board_run.py"), menu, *extra,
                 "--out", str(path), "--log-prefix", str(out / f"session_{key}")])
        if r.returncode != 0 or not path.exists():
            print(f"### scenario {key} ({label}) FAILED", file=sys.stderr)
            continue
        rep = json.loads(path.read_text())
        runs[key] = {
            "label": label,
            "report": path,
            "nonce": rep["nonce"],
            "console": parse_console((out / f"session_{key}.pl.log").read_text()),
        }

    result: dict = {"runs": {}, "complete": len(runs) == len(SCENARIOS)}
    if "d" not in runs:
        print("### no defended run -- cannot enrol a reference", file=sys.stderr)
        return result

    strict = out / "session_reference.json"
    declared = out / "session_reference_declared.json"
    if not enroll(runs["d"]["report"], strict):
        return result
    have_declared = "x" in runs and enroll(runs["x"]["report"], declared, "active_slot")

    for key, info in runs.items():
        row = {"label": info["label"], "console": info["console"], "strict": {}}
        for prof in PROFILES:
            verdict, fails = appraise(info["report"], strict, prof, info["nonce"])
            row["strict"][prof] = verdict
            if prof == "P4":
                row["strict_p4_fails"] = fails
        if have_declared and key in ("x", "o", "t"):
            verdict, fails = appraise(info["report"], declared, "P4", info["nonce"])
            row["declared_p4"] = verdict
            row["declared_p4_fails"] = fails
        result["runs"][key] = row
    return result


def summarise(campaigns: list[dict]) -> dict:
    """Agreement of verdicts and failing checks across campaigns, and the
    spread of every measured number."""
    agg: dict = {"campaigns": len(campaigns),
                 "complete": sum(c["complete"] for c in campaigns),
                 "verdicts": {}, "cost": {}, "window": {}}
    for key, _, _, label in SCENARIOS:
        rows = [c["runs"][key] for c in campaigns if key in c["runs"]]
        if not rows:
            continue
        sig = {json.dumps([r["strict"], r.get("strict_p4_fails"),
                           r.get("declared_p4"), r.get("declared_p4_fails")])
               for r in rows}
        agg["verdicts"][label] = {
            "runs": len(rows),
            "identical_across_runs": len(sig) == 1,
            "strict": rows[0]["strict"],
            "strict_p4_fails": rows[0].get("strict_p4_fails"),
            "declared_p4": rows[0].get("declared_p4"),
            "declared_p4_fails": rows[0].get("declared_p4_fails"),
        }
        costs: dict[str, list[int]] = {}
        for r in rows:
            for k, v in r["console"]["cost"].items():
                costs.setdefault(k, []).append(v)
        agg["cost"][label] = {k: {"min": min(v), "max": max(v), "n": len(v)}
                              for k, v in costs.items()}
        spans, firsts, lasts, res = [], [], [], []
        for r in rows:
            w = r["console"]
            if w.get("poll_iterations"):
                res.append(w["poll_cycles"] / w["poll_iterations"])
            if w.get("first_changed") and w.get("last_changed"):
                firsts.append(w["first_at"])
                lasts.append(w["last_at"])
                spans.append(w["last_at"] - w["first_at"])
        if res:
            agg["window"][label] = {
                "poll_cycles_per_iteration": {"min": min(res), "max": max(res)},
                "landed_runs": len(spans),
            }
            if spans:
                agg["window"][label]["first_to_last_byte_cycles"] = {
                    "min": min(spans), "max": max(spans),
                    "median": statistics.median(spans), "all": spans}
                agg["window"][label]["ready_to_first_byte_cycles"] = {
                    "min": min(firsts), "max": max(firsts),
                    "note": "host U-Boot scripting latency, not a property of the attack"}
    return agg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bit", default=str(
        ROOT / "hw/impl_zcu102_proj/pulsarv_zcu102.runs/impl_1/pulsarv_zcu102_top.bit"))
    ap.add_argument("--campaigns", type=int, default=1)
    ap.add_argument("--keep-on", action="store_true",
                    help="leave the board powered at the end (default: power off)")
    ap.add_argument("--outdir", default=str(ROOT / "spec/campaigns"))
    a = ap.parse_args()
    if not FLASH_HELPER:
        sys.exit("set PULSARV_FLASH to your PCAP flashing helper (see the module docstring)")
    out = pathlib.Path(a.outdir)

    campaigns: list[dict] = []
    try:
        KEEPALIVE.touch()
        for n in range(1, a.campaigns + 1):
            print(f"\n######## campaign {n}/{a.campaigns}")
            campaigns.append(one_campaign(out / f"campaign_{n}", a.bit))
    finally:
        KEEPALIVE.unlink(missing_ok=True)
        if not a.keep_on:
            if RELAY_OFF:
                print("### powering the board off", flush=True)
                subprocess.run(["bash", RELAY_OFF])
            else:
                print("### PULSARV_POWER_OFF not set: power the board off yourself")

    agg = summarise(campaigns)
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(
        {"aggregate": agg, "per_campaign": [c["runs"] for c in campaigns]},
        indent=1, default=str))

    print("\n" + "=" * 78)
    print(f"{'scenario':<28}" + "".join(f"{p:>8}" for p in PROFILES) + "   runs  same")
    print("-" * 78)
    for label, v in agg["verdicts"].items():
        print(f"{label:<28}" + "".join(f"{v['strict'][p]:>8}" for p in PROFILES)
              + f"   {v['runs']:>4}  {'yes' if v['identical_across_runs'] else 'NO'}")
        if v["strict_p4_fails"]:
            print(f"{'':<28}  P4 fails: {', '.join(v['strict_p4_fails'])}")
        if v["declared_p4"]:
            print(f"{'':<28}  declared-exposure reference: {v['declared_p4']}"
                  + (f" ({', '.join(v['declared_p4_fails'])})" if v['declared_p4_fails'] else ""))
    print("=" * 78)
    print(f"### {agg['complete']}/{agg['campaigns']} campaigns complete; "
          f"summary -> {out / 'summary.json'}")
    ok = agg["complete"] == agg["campaigns"] and all(
        v["identical_across_runs"] for v in agg["verdicts"].values())
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
