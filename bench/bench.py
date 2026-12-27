#!/usr/bin/env python3
"""Benchmark helper: `record` one app's scan result, `table` all of them as markdown."""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from gate import NOISY_ZAP_RULES, RISKS, host, load_findings  # noqa: E402


def on_seed(uri):
    return "/soak-canary" in uri


def record(app, scan, seconds, report, out_dir, target, has_seed="no", login=""):
    result = {"app": app, "scan": scan, "minutes": round(int(seconds) / 60, 1), "findings": [], "seed": "-"}
    if os.path.exists(report):
        own = [f for f in load_findings(report) if host(f["site"]) == host(target)]
        if has_seed == "yes":
            # Only an SQL injection finding on the seeded page counts (other probes also hit it).
            result["seed"] = "caught" if any(f["risk"] == 3 and "SQL Injection" in f["name"] and any(map(on_seed, f["uris"]))
                                             for f in own) else "MISSED"
        # The seeded bug is ours, not the app's: leave findings that only hit it out of the app's counts.
        result["findings"] = sorted(
            ({"risk": f["risk"], "name": f["name"], "count": f["count"], "noisy": bool(f["ids"] & NOISY_ZAP_RULES)}
             for f in own if not (f["uris"] and all(map(on_seed, f["uris"])))),
            key=lambda f: -f["risk"])
        # Same rule as the gate's default: known-noisy rules are advisory and don't block.
        result["status"] = "blocked" if any(f["risk"] == 3 and not f["noisy"] for f in result["findings"]) else "passed"
        if login == "failure":
            result["status"] += " (login lost mid-scan)"
    else:
        result["status"] = "scan error"
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, f"{app}.json"), "w") as f:
        json.dump(result, f, indent=1)


def table(in_dir):
    rows = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(in_dir, "*.json")))]
    out = ["# Soak Gate benchmark", "",
           "| App | Scan | Minutes | Seeded bug | Gate | High | Medium | Low | Info |", "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        # Advisory highs (known-noisy rules) don't block, so they are counted apart from High.
        n = [sum(1 for f in r["findings"] if f["risk"] == i and not (i == 3 and f.get("noisy"))) for i in (3, 2, 1, 0)]
        adv = sum(1 for f in r["findings"] if f["risk"] == 3 and f.get("noisy"))
        status = r["status"] + (f" ({adv} advisory)" if adv else "")
        out.append(f"| {r['app']} | {r['scan']} | {r['minutes']} | {r.get('seed', '-')} | {status} | " + " | ".join(map(str, n)) + " |")
    for r in rows:
        shown = [f for f in r["findings"] if f["risk"] >= 1]
        if shown:
            out += ["", f"## {r['app']}", ""] + [f"- {RISKS[f['risk']]}: {f['name']} ({f['count']}){' [advisory]' if f.get('noisy') else ''}"
                                                   for f in shown]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if sys.argv[1] == "record":
        record(*sys.argv[2:10])
    else:
        print(table(sys.argv[2]), end="")
