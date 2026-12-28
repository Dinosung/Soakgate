#!/usr/bin/env python3
"""Fail promotion if ZAP or SARIF findings at or above a risk level are not accepted."""
import argparse
import datetime
import glob
import html
import json
import os
import sys
import tomllib
import urllib.parse

RISKS = ["info", "low", "medium", "high"]
REQUIRED = ("id", "reason", "owner", "expires")
KEYS = set(REQUIRED) | {"url", "tool", "path", "fingerprint"}
LEVELS = {"error": 2, "warning": 2, "note": 1, "none": 0}  # level alone caps at medium
# ZAP rules whose high findings in the benchmark were not bugs a person could confirm,
# so they are advisory unless --block-noisy is set:
# 43    Source Code Disclosure - File Inclusion: response merely differed (Grafana, Ghost).
# 10062 PII Disclosure: a 15-digit ID matched a card-number pattern (Gitea).
# 20020 PHP Version with Known Vulnerabilities: guessed from a version banner (WordPress).
NOISY_ZAP_RULES = {"43", "10062", "20020"}


class GateError(Exception):
    pass


def host(url):
    return urllib.parse.urlsplit(url).hostname


def load_findings(path):
    with open(path) as f:
        report = json.load(f)
    for site in report.get("site", []):
        for a in site.get("alerts", []):
            first = (a.get("instances") or [{}])[0]
            yield {
                "tool": "ZAP",
                "ids": {a.get("alertRef"), a.get("pluginid")} - {None},
                "name": a.get("name") or a.get("alert", "?"),
                "risk": int(a["riskcode"]),
                "count": int(a.get("count") or len(a.get("instances", []))),
                "uris": [i.get("uri", "") for i in a.get("instances", [])],
                "site": site.get("@name", ""),
                "where": site.get("@name", ""),
                "status": "",
                "repro": [("Request", f"{first.get('method', '')} {first.get('uri', '')}".strip()), ("Parameter", first.get("param")),
                          ("Attack", first.get("attack")), ("Evidence", first.get("evidence"))],
            }


def score_risk(value):
    try:
        s = float(value)
    except (TypeError, ValueError):
        return None
    if s != s:  # NaN
        return None
    return 3 if s >= 7 else 2 if s >= 4 else 1 if s > 0 else 0


def find_rule(r, driver, extensions, all_rules):
    ref = r.get("rule") or {}
    rule_id = r.get("ruleId") or ref.get("id")
    index = r.get("ruleIndex", ref.get("index"))
    ci = (ref.get("toolComponent") or {}).get("index")
    rules = (extensions[ci] if isinstance(ci, int) and 0 <= ci < len(extensions) else driver).get("rules", [])
    rule = next((x for x in rules if rule_id and x.get("id") == rule_id), None)
    if rule is None and isinstance(index, int) and 0 <= index < len(rules):
        rule = rules[index]
    rule = rule or all_rules.get(rule_id) or {}
    return rule, str(rule_id or rule.get("id", "?"))


def load_sarif(path):
    try:
        with open(path) as f:
            report = json.load(f)
    except (OSError, ValueError) as e:
        raise GateError(f"cannot read SARIF {path}: {e}")
    if report.get("version") != "2.1.0" or not isinstance(report.get("runs"), list):
        raise GateError(f"{path} is not SARIF 2.1.0")
    for run in report["runs"]:
        driver = run.get("tool", {}).get("driver", {})
        extensions = run.get("tool", {}).get("extensions", [])
        tool = str(driver.get("name", "?"))
        if any(i.get("executionSuccessful") is False for i in run.get("invocations", [])):
            raise GateError(f"{tool} reported a failed run in {path}")
        if not isinstance(run.get("results"), list):
            raise GateError(f"{tool} produced no results array in {path}, so its analysis may not have run")
        all_rules = {x.get("id"): x for c in [driver, *extensions] for x in c.get("rules", [])}
        for r in run["results"]:
            kind = r.get("kind", "fail")
            if kind in ("pass", "notApplicable"):
                continue
            rule, rule_id = find_rule(r, driver, extensions, all_rules)
            risk = score_risk(r.get("properties", {}).get("security-severity"))
            if risk is None:
                risk = score_risk(rule.get("properties", {}).get("security-severity"))
            if risk is None:
                risk = LEVELS.get(r.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning", 2)
            uris = [loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "") for loc in r.get("locations") or []]
            first = ((r.get("locations") or [{}])[0]).get("physicalLocation", {})
            uri, line = first.get("artifactLocation", {}).get("uri", ""), first.get("region", {}).get("startLine")
            suppressed = any(s.get("status", "accepted") == "accepted" for s in r.get("suppressions", []))
            message = r.get("message", {}).get("text", "")
            yield {
                "tool": tool,
                "ids": {rule_id},
                "name": rule.get("shortDescription", {}).get("text") or rule.get("name") or message.split("\n")[0] or rule_id,
                "risk": risk,
                "count": 1,
                "uris": [u for u in uris if u.startswith(("http://", "https://"))],
                "paths": [u for u in uris if u and not u.startswith(("http://", "https://"))],
                "fingerprints": set((r.get("partialFingerprints") or {}).values()) | set((r.get("fingerprints") or {}).values()),
                "where": f"{uri}:{line}" if uri and line else uri,
                # Only the kinds SARIF defines as non-failing are exempt; anything else, typos included, can block.
                "status": "suppressed" if suppressed else kind if kind in ("review", "open", "informational") else "",
                "repro": [("Location", f"{uri}:{line}" if uri and line else uri), ("Message", message)],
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
        unknown = set(e) - KEYS
        if unknown:
            raise ValueError(f"accepted entry {e['id']} has unknown key(s) {', '.join(sorted(unknown))}")
        expires = e["expires"]
        if isinstance(expires, datetime.datetime):
            expires = expires.date()
        elif not isinstance(expires, datetime.date):
            expires = datetime.date.fromisoformat(str(expires))
        (active if expires >= today else expired).append(e)
    return active, [str(e["id"]) for e in expired]


def matches(finding, e):
    rule = str(e["id"])
    if e.get("tool") and e["tool"].lower() != finding["tool"].lower():
        return False
    if not any(i == rule or (rule.endswith("/*") and i.startswith(rule[:-1])) for i in finding["ids"]):
        return False
    if e.get("fingerprint") and e["fingerprint"] not in finding.get("fingerprints", ()):
        return False
    # Without url or path, an entry accepts the rule everywhere; with one, the finding must have such
    # locations and every one must be under it (a finding with none is not accepted).
    if e.get("url") and not (finding["uris"] and all(u.startswith(e["url"]) for u in finding["uris"])):
        return False
    paths = finding.get("paths", [])
    return not (e.get("path") and not (paths and all(p.startswith(e["path"]) for p in paths)))


def clean(value, limit=300):
    value = " ".join(str(value).split()).replace("`", "'")
    return value if len(value) <= limit else value[:limit] + "…"


def summarize(blocking, other, suppressed, expired, fail_on, report_only=False):
    verdict = ("would block (report-only)" if report_only else "BLOCKED") if blocking else "passed"
    lines = [f"## Soak Gate: {verdict}", ""]
    if expired:
        lines += [f"Expired acceptances (now blocking again if found): {', '.join(expired)}", ""]
    for title, rows in ((f"Blocking (risk >= {fail_on}, not accepted)", blocking), ("Non-blocking", other),
                        (f"Suppressed in source, no owner or expiry ({len(suppressed)})", suppressed)):
        if rows:
            lines += [f"### {title}", "", "| Risk | Tool | Finding | ID | Status | Instances | Where |", "|---|---|---|---|---|---|---|"]
            lines += ["| " + " | ".join(html.escape(clean(c)).replace("|", "\\|") for c in (
                RISKS[r["risk"]], r["tool"], r["name"], ", ".join(sorted(r["ids"])), r["status"], r["count"], r["where"])) + " |"
                for r in sorted(rows, key=lambda r: -r["risk"])]
            lines.append("")
        if rows and rows is blocking:
            lines += ["#### How to reproduce", ""]
            for r in rows:
                label = clean(f"{r['tool']}: {r['name']} ({', '.join(sorted(r['ids']))})", 160)
                # Scan results are attacker-influenced: escape HTML outside code spans; inside them, clean() is enough.
                lines += [f"<details><summary>{html.escape(label)}</summary>", ""]
                lines += [f"- **{k}:** `{c}`" for k, v in r.get("repro", []) if v and (c := clean(v))] + ["", "</details>", ""]
    return "\n".join(lines)


def main(argv=None, today=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", nargs="?", help="ZAP JSON report (-J)")
    p.add_argument("--sarif", action="append", default=[], help="SARIF 2.1.0 file or glob; repeatable")
    p.add_argument("--fail-on", choices=RISKS[1:], default="high")
    p.add_argument("--report-only", action="store_true", help="report what would block, but exit 0 (errors still exit 2)")
    p.add_argument("--block-noisy", action="store_true", help="let known-noisy ZAP rules block too")
    p.add_argument("--accepted", help="accepted-findings TOML file")
    p.add_argument("--target", help="only count ZAP findings on this URL's host (ZAP also reports third-party hosts it saw)")
    args = p.parse_args(argv)

    threshold = RISKS.index(args.fail_on)
    try:
        if not args.report and not args.sarif:
            raise GateError("nothing to gate on: give a ZAP report, --sarif, or both")
        accepted, expired = load_accepted(args.accepted, today or datetime.date.today())
        findings, ignored, zap_kept = [], 0, 0
        if args.report:
            for f in load_findings(args.report):
                if args.target and host(f["site"]) != host(args.target):
                    ignored += 1
                    continue
                zap_kept += 1
                findings.append(f)
        files = []
        for pattern in args.sarif:
            matched = sorted(glob.glob(pattern, recursive=True))
            if not matched:
                raise GateError(f"no SARIF file matches {pattern}")
            files += [m for m in matched if m not in files]
        for path in files:
            findings += load_sarif(path)
    except (GateError, ValueError, KeyError, AttributeError, TypeError, tomllib.TOMLDecodeError) as e:
        print(f"::error::{e}")
        return 2
    except OSError as e:
        print(f"::error::cannot read input: {e}")
        return 2
    if ignored and not zap_kept:
        print(f"::error::all {ignored} ZAP findings were on hosts other than {args.target}; check the target URL")
        return 2

    blocking, other, suppressed = [], [], []
    for f in findings:
        if f["status"] == "suppressed":
            suppressed.append(f)
            continue
        if any(matches(f, e) for e in accepted):
            f["status"] = "accepted"
        elif f["tool"] == "ZAP" and f["ids"] & NOISY_ZAP_RULES and not args.block_noisy:
            f["status"] = "advisory (noisy rule)"
        (blocking if f["risk"] >= threshold and not f["status"] else other).append(f)

    text = summarize(blocking, other, suppressed, expired, args.fail_on, args.report_only)
    if ignored:
        text += f"\n{ignored} ZAP finding(s) on other hosts ignored.\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"blocking={len(blocking)}\n")
    return 1 if blocking and not args.report_only else 0


if __name__ == "__main__":
    sys.exit(main())
