import contextlib
import datetime
import io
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


if __name__ == "__main__":
    unittest.main()
