# Soak Gate

**AI writes the code faster than anyone can review it. Use the time a release already sits in staging to check it properly.**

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

## Defaults

| Knob | Default | Why |
|---|---|---|
| Minimum soak | 2 hours | Long enough for a full active scan of a typical app; tune per service. |
| Blocks promotion | unaccepted **high** findings | Blocking on everything means people route around the gate. |
| Below threshold | reported in the run summary, never blocks | Triage on your normal cadence. |
| Accepting a finding | PR to `.soakgate/accepted.toml` with owner, reason, expiry, and ideally a URL prefix | Risk acceptance is reviewed, scoped, and expires on its own. Without a URL it covers that rule everywhere. |
| Releases in flight | one at a time; newer merges batch behind it | A busy repo still ships: the soak doesn't restart on every merge. |
| Emergency fix | skip the timer with approval, never the scan | See [hotfix lane](docs/pattern.md#hotfix-lane). |

## Quickstart (GitHub Actions)

1. In **Settings → Environments**, create `soak` with a wait timer (e.g. 120 min) and `production` with required reviewers if you want them. Turn off admin bypass on both. Wait timers and reviewers need a public repo, or GitHub Enterprise for private repos; otherwise see [choosing the soak length](docs/pattern.md#choosing-the-soak-length).
2. Copy [examples/release.yml](examples/release.yml) to `.github/workflows/` and swap in your deploy and test commands.
3. Optional: add `.soakgate/accepted.toml` ([example](examples/accepted.toml)).

The security track is one step:

```yaml
- uses: Dinosung/soakgate@v0.1.0
  with:
    target: https://staging.example.com
    scan: full        # or baseline for a passive scan in minutes
    fail-on: high     # low | medium | high
```

It runs an [OWASP ZAP](https://www.zaproxy.org/) scan against the deployed candidate, uploads the HTML and JSON reports as an artifact, writes a findings table to the run summary, and fails the job if any unaccepted finding on the target's host is at or above `fail-on`. Findings ZAP saw on third-party hosts, such as CDNs, are listed as ignored.

| Input | Default | |
|---|---|---|
| `target` | required | URL of the staging deployment. Never point it at production. |
| `scan` | `full` | `baseline` is passive; `full` sends real attack traffic to `target`. |
| `fail-on` | `high` | Lowest risk that blocks. |
| `accepted` | `.soakgate/accepted.toml` | Accepted-findings file. |
| `zap-args` | | Extra ZAP options, whitespace-separated, e.g. `-c rules.tsv -n app.context` (paths relative to the workspace). |
| `report-name` | `soakgate-report` | Artifact name; make it unique if you scan several targets in one run. |
| `zap-image` | `ghcr.io/zaproxy/zaproxy:stable` | Pin a version for reproducible runs. |

Output: `blocking`, the number of blocking findings. Needs Docker and Python 3.11+ on the runner (`ubuntu-latest` has both).

## What it is not

- **Not a pentest.** Automated scanners find a known class of issues. Keep your human testers for logic flaws and chained attacks.
- **Not a replacement for PR-time checks.** Fast checks still belong on the PR. Soak Gate is for what is too slow to put there.
- **Only as good as staging.** A scan of a half-configured environment with no auth and no data finds little. See [staging requirements](docs/pattern.md#staging-has-to-be-real-enough).

## Status

v0.1. The pattern doc is the main thing; the action covers web apps with ZAP. Ideas for next: SARIF input so any scanner can feed the gate, and baseline diffing against the last promoted release. Issues and critique welcome, especially "we tried this and here's what broke".

## License

Apache-2.0
