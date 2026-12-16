#!/usr/bin/env python3
"""Fail promotion if a ZAP report has unaccepted findings at or above a risk level."""
import argparse
import datetime
import json
import os
import sys
import tomllib
import urllib.parse

RISKS = ["info", "low", "medium", "high"]
REQUIRED = ("id", "reason", "owner", "expires")


def host(url):
    return urllib.parse.urlsplit(url).hostname


def load_findings(path):
    with open(path) as f:
        report = json.load(f)
    for site in report.get("site", []):
        for a in site.get("alerts", []):
            yield {
                "ids": {a.get("alertRef"), a.get("pluginid")} - {None},
                "name": a.get("name") or a.get("alert", "?"),
                "risk": int(a["riskcode"]),
                "count": int(a.get("count") or len(a.get("instances", []))),
                "uris": [i.get("uri", "") for i in a.get("instances", [])],
                "site": site.get("@name", ""),
            }


def load_accepted(path, today):
    if not path or not os.path.exists(path):
        return [], []
    with open(path, "rb") as f:
        entries = tomllib.load(f).get("accept", [])
    active, expired = [], []
    for e in entries:
        missing = [k for k in REQUIRED if not e.get(k)]
        if missing:
            raise ValueError(f"accepted entry {e.get('id', '?')} is missing {', '.join(missing)}")
        expires = e["expires"]
        if isinstance(expires, datetime.datetime):
            expires = expires.date()
        elif not isinstance(expires, datetime.date):
            expires = datetime.date.fromisoformat(str(expires))
        if expires >= today:
            active.append((str(e["id"]), e.get("url", "")))
        else:
            expired.append(str(e["id"]))
    return active, expired


def is_accepted(finding, accepted):
    # Without a url, an entry accepts the rule everywhere; with one, every instance must be under it.
    return any(i in finding["ids"] and all(u.startswith(url) for u in finding["uris"]) for i, url in accepted)


def summarize(blocking, other, expired, fail_on):
    lines = [f"## Soak Gate: {'BLOCKED' if blocking else 'passed'}", ""]
    if expired:
        lines += [f"Expired acceptances (now blocking again if found): {', '.join(expired)}", ""]
    for title, rows in ((f"Blocking (risk >= {fail_on}, not accepted)", blocking), ("Non-blocking", other)):
        if rows:
            lines += [f"### {title}", "", "| Risk | Finding | ID | Instances | Site |", "|---|---|---|---|---|"]
            lines += [f"| {RISKS[r['risk']]} | {r['name']}{' (accepted)' if r['accepted'] else ''} | {', '.join(sorted(r['ids']))} | {r['count']} | {r['site']} |"
                      for r in sorted(rows, key=lambda r: -r["risk"])]
            lines.append("")
    return "\n".join(lines)


def main(argv=None, today=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", help="ZAP JSON report (-J)")
    p.add_argument("--fail-on", choices=RISKS[1:], default="high")
    p.add_argument("--accepted", help="accepted-findings TOML file")
    p.add_argument("--target", help="only count findings on this URL's host (ZAP also reports third-party hosts it saw)")
    args = p.parse_args(argv)

    threshold = RISKS.index(args.fail_on)
    try:
        accepted, expired = load_accepted(args.accepted, today or datetime.date.today())
    except (ValueError, KeyError, AttributeError, TypeError, tomllib.TOMLDecodeError) as e:
        print(f"::error::invalid accepted-findings file: {e}")
        return 2
    blocking, other, ignored = [], [], 0
    for f in load_findings(args.report):
        if args.target and host(f["site"]) != host(args.target):
            ignored += 1
            continue
        f["accepted"] = is_accepted(f, accepted)
        (blocking if f["risk"] >= threshold and not f["accepted"] else other).append(f)

    if ignored and not blocking and not other:
        print(f"::error::all {ignored} findings were on hosts other than {args.target}; check the target URL")
        return 2
    text = summarize(blocking, other, expired, args.fail_on)
    if ignored:
        text += f"\n{ignored} finding(s) on other hosts ignored.\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"blocking={len(blocking)}\n")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
