# Soak Gate

**AI writes the code faster than anyone can review it. Use the time a release already sits in staging to check it properly.**

![Soak Gate run summary: blocked on SQL injection and redirect findings; medium and low findings reported but not blocking](docs/img/gate-summary.png)

*The gate's output on the [Juice Shop benchmark run](https://github.com/Dinosung/soakgate/blob/bench/bench/reports/juice-shop.json) (raw ZAP report): SQL injection and an open redirect (flagged by two ZAP rules) block the release; medium and low findings are reported and don't. Shortened to the first non-blocking rows.*

Soak Gate is a release pattern plus a small GitHub Action. Every release candidate soaks in staging for a minimum window. During that window three tracks run in parallel, and the candidate is promoted only when all three pass:

```mermaid
flowchart LR
  A[PR checks<br/>fast: lint, unit, SAST] --> B[deploy to staging]
  B --> C[soak timer]
  B --> D[functional track<br/>blue/green, smoke, synthetic traffic]
  B --> E[security track<br/>slow, deep scans of the running app]
  C & D & E --> F{gate}
  F -->|pass| G[promote to production]
  F -->|block| H[fix, or accept with owner + expiry]
```

## Why

- **PR checks have to be fast**, so the slow security work (active DAST, authenticated crawls, fuzzing) gets cut or runs nightly against something nobody is about to ship.
- **AI-generated changes are larger and more frequent**, and a reviewer approving a 900-line diff is not the same as knowing what it does at runtime.
- **Most pipelines already have a pre-prod stage where builds sit and wait.** Soak Gate turns that idle time into the window where the deep checks run, against the exact artifact that will ship.

None of the parts are new: bake time, progressive delivery, DAST in CI. The pattern is the composition and the opinionated defaults below. Full rationale: [docs/pattern.md](docs/pattern.md).

## Benchmark

We ran Soak Gate against throwaway instances of popular open-source apps, started from their official Docker images on GitHub-hosted runners (December 2026). Only findings on the app under test were counted.

| App | Scan | Minutes | Gate | High | Medium | Low |
|---|---|---|---|---|---|---|
| OWASP Juice Shop (deliberately vulnerable control) | full, active, AJAX spider | 44.4 | **blocked** | 3 | 7 | 8 |
| Gitea | baseline, passive | 1.0 | passed | 0 | 4 | 4 |
| Grafana | baseline, passive | 1.0 | passed | 0 | 1 | 6 |
| Keycloak | baseline, passive | 0.8 | passed | 0 | 4 | 4 |
| Ghost | baseline, passive | 0.8 | passed | 0 | 4 | 7 |
| WordPress | baseline, passive | 0.8 | **blocked** | 1 | 7 | 10 |

- **It catches real issues.** The active scan of Juice Shop found SQL injection and an open redirect (flagged by two ZAP rules), and the gate blocked.
- **It doesn't block on noise.** On Gitea, Grafana, Keycloak and Ghost the passive scan found no highs. The mediums were mostly missing or weak security headers (CSP, clickjacking, cross-origin policies), plus missing anti-CSRF tokens on Gitea and missing Subresource Integrity on Ghost. They are reported in the summary but never block.
- **The WordPress block is the accept-or-fix workflow in action.** ZAP flagged the PHP version the official image advertises (it also sends `X-Powered-By`). Hide it (`expose_php = Off`) or accept the finding with an owner and an expiry.
- **Limits:** scans were unauthenticated, so the passive runs cover public pages only. Ghost and Keycloak ran in development mode. Results reflect each image's latest version on the run date.

Reproduce it with the workflow on the [`bench` branch](https://github.com/Dinosung/soakgate/tree/bench); the summary is in [`bench/results.md`](https://github.com/Dinosung/soakgate/blob/bench/bench/results.md) and each app's raw ZAP report in [`bench/reports/`](https://github.com/Dinosung/soakgate/tree/bench/bench/reports). Scan times and counts vary a little between runs.

## Defaults

| Knob | Default | Why |
|---|---|---|
| Minimum soak | 2 hours | Long enough for a full active scan of a typical app; tune per service. |
| Blocks promotion | unaccepted **high** findings | Blocking on everything means people route around the gate. |
| Below threshold | reported in the run summary, never blocks | Triage on your normal cadence. |
<<<<<<< HEAD
| Known-noisy rules | reported as advisory, never block on their own | Measured, not guessed: ZAP's "Source Code Disclosure - File Inclusion" falsely blocked Grafana and Ghost in the benchmark. `block-noisy-rules: true` restores blocking. |
=======
| Known-noisy rules | reported as advisory, never block on their own | ZAP's "Source Code Disclosure - File Inclusion" falsely blocked Grafana and Ghost in the active-scan benchmark runs. The trade-off: a real hit from that rule won't block either. `block-noisy-rules: true` restores blocking. |
>>>>>>> main
| Accepting a finding | PR to `.soakgate/accepted.toml` with owner, reason, expiry, and ideally a URL prefix | Risk acceptance is reviewed, scoped, and expires on its own. Without a URL it covers that rule everywhere. |
| Releases in flight | one at a time; newer merges batch behind it | A busy repo still ships: the soak doesn't restart on every merge. |
| Emergency fix | skip the timer with approval, never the scan | See [hotfix lane](docs/pattern.md#hotfix-lane). |

## Adopt it in steps

Nobody adds a gate that might block their deploys in week one, so start by watching:

1. **Try it (a few minutes).** Copy [examples/try-it.yml](examples/try-it.yml) into `.github/workflows/`, open Actions, click "Try Soak Gate", and paste a staging URL you own. It runs a passive scan (no attack traffic) and reports findings without blocking anything. No staging site? Leave the URL blank: demo mode scans a throwaway OWASP Juice Shop inside the runner.
2. **Report on every release.** Add the step below to your pipeline with `scan: baseline` and `report-only: true`. For a week or two, see what it *would* have blocked, then fix or accept those.
3. **Gate.** Remove `report-only`. Unaccepted high-risk findings now block promotion.
4. **Full soak.** Switch to `scan: full` and add the soak timer and parallel tracks below. Feed in other scanners through [SARIF](#bring-your-own-scanner-sarif) whenever you like.

## Full pipeline (GitHub Actions)

1. In **Settings → Environments**, create `soak` with a wait timer (e.g. 120 min) and `production` with required reviewers if you want them. Turn off admin bypass on both. Wait timers and reviewers need a public repo, or GitHub Enterprise for private repos; otherwise see [choosing the soak length](docs/pattern.md#choosing-the-soak-length).
2. Copy [examples/release.yml](examples/release.yml) to `.github/workflows/` and swap in your deploy and test commands.
3. Optional: add `.soakgate/accepted.toml` ([example](examples/accepted.toml)).

The security track is one step:

```yaml
- uses: Dinosung/soakgate@ba80211920945bfee0e61d1b854606db6b1159ff
  with:
    target: https://staging.example.com
    scan: full        # or baseline for a passive scan in minutes
    fail-on: high     # low | medium | high
```

It runs an [OWASP ZAP](https://www.zaproxy.org/) scan against the deployed candidate, uploads the HTML and JSON reports as an artifact, writes a findings table to the run summary (with the request, parameter, payload and evidence for each blocking finding, so a person can confirm it in minutes), and fails the job if any unaccepted finding on the target's host is at or above `fail-on`. Findings ZAP saw on third-party hosts, such as CDNs, are listed as ignored.

| Input | Default | |
|---|---|---|
| `target` | | URL of the staging deployment; required unless `scan: none`. Never point it at production. |
| `scan` | `full` | `baseline` is passive; `full` sends real attack traffic to `target`; `none` skips ZAP and gates only on `sarif`. |
| `sarif` | | SARIF 2.1.0 files from earlier steps, whitespace- or newline-separated; globs allowed. See below. |
| `fail-on` | `high` | Lowest risk that blocks. |
| `block-noisy-rules` | `false` | `true` lets known-noisy ZAP rules block too. |
| `report-only` | `false` | `true` reports what would block without failing the job. Gate errors (a missing report, a failed scan) still fail it. |
| `accepted` | `.soakgate/accepted.toml` | Accepted-findings file. |
| `zap-args` | | Extra ZAP options, whitespace-separated, e.g. `-c rules.tsv -n app.context` (paths relative to the workspace). |
| `report-name` | `soakgate-report` | Artifact name; make it unique if you scan several targets in one run. |
| `zap-image` | `ghcr.io/zaproxy/zaproxy:stable` | Pin a version for reproducible runs. |

Pin the action to a full commit SHA, as above, rather than a tag: GitHub recommends it for third-party actions, and a security gate should follow its own advice.

Output: `blocking`, the number of blocking findings across all inputs. Needs Docker (for ZAP) and Python 3.11+ on the runner (`ubuntu-latest` has both).

## Bring your own scanner (SARIF)

Any scanner that writes [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) can feed the same gate, beside ZAP or instead of it. Run the scanner as its own step, then hand the file over:

```yaml
- name: Dependency scan
  run: docker run --rm -v "$PWD:/src" aquasec/trivy fs --format sarif --output /src/trivy.sarif /src
- uses: Dinosung/soakgate@ba80211920945bfee0e61d1b854606db6b1159ff
  with:
    target: https://staging.example.com
    scan: full          # or none to gate on SARIF alone
    sarif: trivy.sarif  # several files or globs: reports/*.sarif
```

How SARIF findings are judged:

- **Risk** comes from `security-severity` (on the result, else its rule), in GitHub code scanning's bands: 7.0+ high, 4.0–6.9 medium, 0.1–3.9 low. A finding with only a `level` caps at medium, because many tools use `error` for lint and code quality; only a real score reaches high.
- **In-source suppressions** never block, but they carry no owner or expiry, so the summary lists them in their own table with a count.
- **Kinds:** `pass` and `notApplicable` are skipped; `review`, `open` and `informational` are shown and never block.
- **Accepting** works in the same `accepted.toml`, with three optional keys, `tool` (the scanner's name), `path` (a file-path prefix) and `fingerprint` (one exact finding, even when its line moves), plus an `id` ending in `/*` to cover a rule family. A `path` or `url` entry accepts a finding only if every one of its locations is under that prefix. An unknown key is an error, so a typo can't silently widen an acceptance.
- **It fails closed:** a missing file, a glob that matches nothing, invalid JSON, a version other than 2.1.0, a run with no results array, or a run whose scanner reports `executionSuccessful: false` all fail the gate instead of passing it. A scanner that exits non-zero on findings needs `continue-on-error: true`, so the gate still runs and decides.

## Other CI systems

`gate.py` is one standard-library Python file, so it runs anywhere: download it at a pinned commit and point it at a ZAP report, SARIF files or both. [recipes/gitlab-ci.yml](recipes/gitlab-ci.yml) is a GitLab CI job to start from. More recipes are welcome.

## What it is not

- **Not a pentest.** Automated scanners find a known class of issues. Keep your human testers for logic flaws and chained attacks.
- **Not a replacement for PR-time checks.** Fast checks still belong on the PR. Soak Gate is for what is too slow to put there.
- **Only as good as staging.** A scan of a half-configured environment with no auth and no data finds little. See [staging requirements](docs/pattern.md#staging-has-to-be-real-enough).

## Status

v0.2. The action covers web apps with ZAP, takes findings from any SARIF scanner, and can run report-only while you build trust in it. Ideas for next: a proof convention so tools that confirm an exploit can say so, and baseline diffing against the last promoted release. Issues and critique welcome, especially "we tried this and here's what broke".

## License

Apache-2.0
