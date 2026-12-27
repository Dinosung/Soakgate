import contextlib
import datetime
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import gate  # noqa: E402

REPORT = os.path.join(os.path.dirname(__file__), "fixtures", "zap-report.json")
TODAY = datetime.date(2026, 12, 15)


def run(*args, accepted=None):
    argv = [REPORT, *args]
    with tempfile.TemporaryDirectory() as d:
        if accepted is not None:
            path = os.path.join(d, "accepted.toml")
            with open(path, "w") as f:
                f.write(accepted)
            argv += ["--accepted", path]
        with contextlib.redirect_stdout(io.StringIO()):
            return gate.main(argv, today=TODAY)


SQLI = 'id = "40018"\nreason = "WAF rule, fix in SEC-1"\nowner = "@team"\n'


class GateTest(unittest.TestCase):
    def setUp(self):
        for var in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT"):
            os.environ.pop(var, None)

    def test_high_finding_blocks(self):
        self.assertEqual(run("--fail-on", "high"), 1)

    def test_accepted_high_passes(self):
        self.assertEqual(run(accepted=f"[[accept]]\n{SQLI}expires = 2027-01-01\n"), 0)

    def test_expired_acceptance_blocks_again(self):
        self.assertEqual(run(accepted=f"[[accept]]\n{SQLI}expires = 2026-12-14\n"), 1)

    def test_lower_threshold_catches_medium(self):
        self.assertEqual(run("--fail-on", "medium", accepted=f"[[accept]]\n{SQLI}expires = 2027-01-01\n"), 1)

    def test_accept_by_alert_ref(self):
        accepted = (f"[[accept]]\n{SQLI}expires = 2027-01-01\n"
                    '[[accept]]\nid = "10038-1"\nreason = "r"\nowner = "@o"\nexpires = 2027-01-01\n')
        self.assertEqual(run("--fail-on", "medium", accepted=accepted), 0)

    def test_acceptance_requires_owner_reason_expiry(self):
        self.assertEqual(run(accepted='[[accept]]\nid = "40018"\nreason = "trust me"\n'), 2)

    def test_url_scoped_acceptance(self):
        base = f"[[accept]]\n{SQLI}expires = 2027-01-01\n"
        self.assertEqual(run(accepted=base + 'url = "https://staging.example.com/search"\n'), 0)
        self.assertEqual(run(accepted=base + 'url = "https://staging.example.com/admin"\n'), 1)

    def test_writes_github_outputs(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["GITHUB_STEP_SUMMARY"] = os.path.join(d, "summary.md")
            os.environ["GITHUB_OUTPUT"] = os.path.join(d, "output")
            run()
            with open(os.environ["GITHUB_OUTPUT"]) as f:
                self.assertEqual(f.read(), "blocking=1\n")
            with open(os.environ["GITHUB_STEP_SUMMARY"]) as f:
                self.assertIn("BLOCKED", f.read())

    def test_other_hosts_do_not_block(self):
        import json
        with open(REPORT) as f:
            report = json.load(f)
        cdn = dict(report["site"][0], **{"@name": "https://cdn.example.net"})
        report["site"] = [dict(report["site"][0], alerts=report["site"][0]["alerts"][1:]), cdn]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            with open(path, "w") as f:
                json.dump(report, f)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main([path], today=TODAY), 1)
                self.assertEqual(gate.main([path, "--target", "https://staging.example.com/app"], today=TODAY), 0)
                self.assertEqual(gate.main([path, "--target", "http://staging.example.com"], today=TODAY), 0)
                self.assertEqual(gate.main([path, "--target", "https://cdn.example.net"], today=TODAY), 1)
                self.assertEqual(gate.main([REPORT, "--target", "https://typo.example.com"], today=TODAY), 2)


TRIVY = os.path.join(os.path.dirname(__file__), "fixtures", "trivy.sarif")


def sarif(d, results, rules=(), tool="Tool", version="2.1.0", ok=True, name="r.sarif"):
    path = os.path.join(d, name)
    report = {"version": version, "runs": [{
        "tool": {"driver": {"name": tool, "rules": list(rules)}},
        "invocations": [{"executionSuccessful": ok}], "results": list(results)}]}
    with open(path, "w") as f:
        json.dump(report, f)
    return path


def rule(rid, score=None, level=None):
    r = {"id": rid}
    if score is not None:
        r["properties"] = {"security-severity": score}
    if level:
        r["defaultConfiguration"] = {"level": level}
    return r


def result(rid, path="src/app.py", **extra):
    return {"ruleId": rid, "message": {"text": rid},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 1}}}], **extra}


def gate_run(argv, accepted=None):
    with tempfile.TemporaryDirectory() as d:
        if accepted is not None:
            acc = os.path.join(d, "accepted.toml")
            with open(acc, "w") as f:
                f.write(accepted)
            argv = [*argv, "--accepted", acc]
        with contextlib.redirect_stdout(io.StringIO()):
            return gate.main(argv, today=TODAY)


def entry(**keys):
    keys = {"reason": "r", "owner": "@o", "expires": "2027-01-01", **keys}
    return "[[accept]]\n" + "".join(f'{k} = "{v}"\n' for k, v in keys.items())


class SarifTest(unittest.TestCase):
    def setUp(self):
        for var in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT"):
            os.environ.pop(var, None)
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_trivy_report_blocks_on_its_critical(self):
        self.assertEqual(gate_run(["--sarif", TRIVY]), 1)
        self.assertEqual(gate_run(["--sarif", TRIVY], accepted=entry(tool="trivy", id="CVE-2024-0001")), 0)

    def test_level_alone_caps_at_medium(self):
        p = sarif(self.d, [result("E", level="error"), result("W", level="warning")])
        self.assertEqual(gate_run(["--sarif", p, "--fail-on", "high"]), 0)
        self.assertEqual(gate_run(["--sarif", p, "--fail-on", "medium"]), 1)

    def test_result_score_overrides_rule_score(self):
        low_rule = sarif(self.d, [result("R", properties={"security-severity": "8.1"})], [rule("R", "2.0")], name="a.sarif")
        high_rule = sarif(self.d, [result("R", properties={"security-severity": "1.0"})], [rule("R", "9.0")], name="b.sarif")
        self.assertEqual(gate_run(["--sarif", low_rule]), 1)
        self.assertEqual(gate_run(["--sarif", high_rule]), 0)

    def test_suppressions(self):
        hi = [rule("R", "9.0")]
        for sup, code in (({"kind": "inSource"}, 0), ({"kind": "external", "status": "accepted"}, 0),
                          ({"kind": "external", "status": "underReview"}, 1)):
            p = sarif(self.d, [result("R", suppressions=[sup])], hi)
            self.assertEqual(gate_run(["--sarif", p]), code, sup)

    def test_kinds(self):
        hi = [rule("R", "9.0")]
        self.assertEqual(gate_run(["--sarif", sarif(self.d, [result("R", kind="pass")], hi)]), 0)
        self.assertEqual(gate_run(["--sarif", sarif(self.d, [result("R", kind="review")], hi)]), 0)

    def test_acceptance_keys(self):
        p = sarif(self.d, [result("auth/high", path="app/api/x.ts", partialFingerprints={"tryx/v1": "abc123"})],
                  [rule("auth/high", "8.0")], tool="Scanner")
        self.assertEqual(gate_run(["--sarif", p]), 1)
        for e in (entry(tool="Scanner", id="auth/high"), entry(id="auth/*"), entry(id="auth/high", path="app/"),
                  entry(id="auth/high", fingerprint="abc123")):
            self.assertEqual(gate_run(["--sarif", p], accepted=e), 0, e)
        for e in (entry(id="auth/high", path="lib/"), entry(id="auth/high", fingerprint="zzz"),
                  entry(id="auth/high", expires="2026-12-14"), entry(id="au/*")):
            self.assertEqual(gate_run(["--sarif", p], accepted=e), 1, e)

    def test_tool_scoped_acceptance(self):
        a = sarif(self.d, [result("X1")], [rule("X1", "9.0")], tool="ToolA", name="a.sarif")
        b = sarif(self.d, [result("X1")], [rule("X1", "9.0")], tool="ToolB", name="b.sarif")
        self.assertEqual(gate_run(["--sarif", a, "--sarif", b], accepted=entry(tool="ToolA", id="X1")), 1)
        self.assertEqual(gate_run(["--sarif", a], accepted=entry(tool="ToolA", id="X1")), 0)

    def test_errors_fail_closed(self):
        bad = os.path.join(self.d, "bad.sarif")
        with open(bad, "w") as f:
            f.write("{not json")
        for argv in (["--sarif", os.path.join(self.d, "missing.sarif")], ["--sarif", os.path.join(self.d, "*.nothing")],
                     ["--sarif", bad], ["--sarif", sarif(self.d, [], version="2.0.0")],
                     ["--sarif", sarif(self.d, [], ok=False)], []):
            self.assertEqual(gate_run(argv), 2, argv)
        self.assertEqual(gate_run(["--sarif", TRIVY], accepted=entry(id="X", fingerprnt="abc")), 2)

    def test_zap_plus_two_sarif_files(self):
        a = sarif(self.d, [result("A")], [rule("A", "9.0")], name="a.sarif")
        os.environ["GITHUB_OUTPUT"] = os.path.join(self.d, "out")
        self.assertEqual(gate_run([REPORT, "--sarif", a, "--sarif", TRIVY]), 1)
        with open(os.environ["GITHUB_OUTPUT"]) as f:
            self.assertEqual(f.read(), "blocking=3\n")

    def test_glob_and_empty_report(self):
        sarif(self.d, [], name="x.sarif")
        self.assertEqual(gate_run(["--sarif", os.path.join(self.d, "*.sarif")]), 0)

    def test_scoped_acceptance_needs_a_matching_location(self):
        hi = [rule("R", "9.0")]
        for res in ({"ruleId": "R", "message": {"text": "x"}}, result("R", path="https://other.example/x"),
                    {"ruleId": "R", "message": {"text": "x"}, "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": "services/legacy/a.py"}}},
                        {"physicalLocation": {"artifactLocation": {"uri": "src/b.py"}}}]}):
            p = sarif(self.d, [res], hi)
            self.assertEqual(gate_run(["--sarif", p], accepted=entry(id="R", path="services/legacy/")), 1, res)
            self.assertEqual(gate_run(["--sarif", p], accepted=entry(id="R", url="https://staging.example.com")), 1, res)

    def test_negative_rule_index_uses_no_rule(self):
        p = sarif(self.d, [{"ruleIndex": -1, "level": "error", "message": {"text": "x"}}], [rule("A", "9.0"), rule("B", "1.0")])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            gate.main(["--sarif", p, "--fail-on", "low"], today=TODAY)
        self.assertIn("| medium |", out.getvalue())  # level alone, not rule B's low score

    def test_rules_in_tool_extensions(self):
        path = os.path.join(self.d, "codeql.sarif")
        report = {"version": "2.1.0", "runs": [{"tool": {
            "driver": {"name": "CodeQL", "rules": [{"id": "decoy", "properties": {"security-severity": "1.0"}}]},
            "extensions": [{"name": "codeql/python-queries", "rules": [
                {"id": "py/sql-injection", "properties": {"security-severity": "8.8"}}]}]},
            "results": [{"ruleId": "py/sql-injection", "rule": {"id": "py/sql-injection", "index": 0, "toolComponent": {"index": 0}},
                         "ruleIndex": 0, "level": "error", "message": {"text": "x"}}]}]}
        with open(path, "w") as f:
            json.dump(report, f)
        self.assertEqual(gate_run(["--sarif", path]), 1)

    def test_missing_results_fails_closed(self):
        path = os.path.join(self.d, "nores.sarif")
        with open(path, "w") as f:
            json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "T"}}}]}, f)
        self.assertEqual(gate_run(["--sarif", path]), 2)

    def test_unknown_kind_can_block(self):
        self.assertEqual(gate_run(["--sarif", sarif(self.d, [result("R", kind="Fail")], [rule("R", "9.0")])]), 1)

    def test_report_only(self):
        os.environ["GITHUB_OUTPUT"] = os.path.join(self.d, "out")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gate.main(["--sarif", TRIVY, "--report-only"], today=TODAY), 0)
        self.assertIn("would block (report-only)", out.getvalue())
        with open(os.environ["GITHUB_OUTPUT"]) as f:
            self.assertEqual(f.read(), "blocking=1\n")
        self.assertEqual(gate_run(["--sarif", os.path.join(self.d, "none.sarif"), "--report-only"]), 2)

    def test_blocking_findings_show_how_to_reproduce(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            gate.main([REPORT, "--sarif", TRIVY], today=TODAY)
        text = out.getvalue()
        self.assertIn("#### How to reproduce", text)
        self.assertIn("**Request:** `GET https://staging.example.com/search?q=1`", text)
        self.assertIn("**Parameter:** `q`", text)
        self.assertIn("**Location:** `requirements.txt:3`", text)
        self.assertIn("Package: example-lib Installed Version: 1.0.0", text)
        self.assertNotIn("CSP", text.split("#### How to reproduce")[1].split("### Non-blocking")[0])  # only blocking findings

    def test_scan_text_cannot_inject_markup(self):
        evil = "a</summary></details><img src=x>\n\n[l](http://e) | x"
        p = sarif(self.d, [result("R", properties={"security-severity": "9.0"})], [{"id": "R\n\n<b>", "name": evil}])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            gate.main(["--sarif", p], today=TODAY)
        text = out.getvalue()
        self.assertNotIn("<img", text)
        self.assertNotIn("</summary></details>", text)
        self.assertNotIn("<b>", text)
        self.assertNotIn("\n\n[l]", text)

    def test_noisy_rules_are_advisory_unless_opted_in(self):
        path = os.path.join(self.d, "noisy.json")
        with open(REPORT) as f:
            report = json.load(f)
        report["site"][0]["alerts"] = [dict(report["site"][0]["alerts"][0], pluginid="43", alertRef="43",
                                            name="Source Code Disclosure - File Inclusion")]
        with open(path, "w") as f:
            json.dump(report, f)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gate.main([path], today=TODAY), 0)
        self.assertIn("advisory (noisy rule)", out.getvalue())
        self.assertEqual(gate_run([path, "--block-noisy"]), 1)

    def test_standard_library_only(self):
        import ast
        with open(gate.__file__) as f:
            tree = ast.parse(f.read())
        names = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        names |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertTrue(names <= set(sys.stdlib_module_names), names - set(sys.stdlib_module_names))


if __name__ == "__main__":
    unittest.main()
