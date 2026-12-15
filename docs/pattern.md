# The Soak Gate pattern

## Problem

Coding agents now write a large share of production code. Changes arrive faster and larger, and review has turned into skimming a diff that looks plausible. Meanwhile the checks that would catch runtime security problems, such as active scanning of a running app, authenticated crawling and fuzzing, take hours. They don't fit in a PR check, so teams either skip them or run them on a nightly schedule against whatever happens to be deployed, disconnected from any release decision.

## The pattern

1. **Every release candidate soaks in staging for a minimum window** before it can reach production. The window is a property of the pipeline, not a suggestion.
2. **Three tracks run in parallel during the soak**, all against the exact artifact that will ship:
   - **Clock:** the minimum soak time.
   - **Functional:** does it still work? Blue/green or canary cutover checks, smoke and integration tests, synthetic traffic, error-rate and latency comparison with the current release.
   - **Security:** is it safe? Long-running checks against the deployed candidate: active DAST, authenticated scans, API fuzzing, anything too slow for a PR.
3. **Promotion requires all three.** The gate blocks only on findings at or above a severity threshold that nobody has explicitly accepted. Everything below is reported and triaged on your normal cadence.
4. **Accepting a risk is a reviewed change with an expiry.** Accepted findings live in the repo with an owner, a reason, a date and ideally a URL scope. When the date passes, the finding blocks again.

The soak exists because the code was not written or fully read by a human. The window is how long you are willing to wait for evidence instead of trust.

## Design decisions

### Block narrowly, report broadly

A gate that blocks on every medium finding gets disabled within a month. Default to blocking on high-risk findings only and show everything else in the run summary. Lower the threshold per service once the backlog is clean.

### Accepted findings expire

"Won't fix" without a date becomes permanent. Requiring an owner, a reason and an expiry turns risk acceptance into a reviewable diff, and an expired entry puts the decision back in front of a person.

### One release in flight

If every merge restarts the soak, a busy repo never ships. Run one release at a time and let newer merges queue and go out together as the next batch. In GitHub Actions this is `concurrency` with `cancel-in-progress: false`.

### Staging has to be real enough

A scanner can only test what it can reach. Minimums for the security track to mean anything:

- Same build artifact and configuration as production, with only secrets and endpoints swapped.
- Seeded, representative data. Never production data.
- Test accounts for each role, so scans run authenticated (in ZAP, a context file and user via `zap-args`, e.g. `-n app.context -U tester`).
- Isolated from production systems and third-party side effects (emails, payments, webhooks), because active scans send real attack traffic.

### Hotfix lane

Production incidents can't wait two hours. Keep a separate manual path that skips the soak timer with explicit approval, but still runs the security scan, either before or right after deploy. The audit trail records every time it was used. If it is used weekly, the minimum soak is set wrong.

### Timeouts are decisions

Set a hard timeout on the security track. A scan that times out fails the gate, the same as a finding. Otherwise "the scan is slow today" becomes a silent bypass.

## Choosing the soak length

Start with the duration of your slowest security check plus margin; two hours is a reasonable default for a full ZAP scan of a mid-sized web app. Then measure: if scans routinely finish in 30 minutes, shorten the window; if the functional track catches regressions late in the window, lengthen it.

In GitHub Actions, the clock is an environment wait timer on a `soak` job that runs in parallel with the other tracks. The job waits in the queue without using runner minutes. Wait timers are available on public repositories, and on private repositories only with GitHub Enterprise; otherwise, replace that job with a `sleep` (which does use runner minutes). Disable admin bypass on the `soak` and `production` environments so the window can't be skipped quietly.

## What this does not solve

- **Logic flaws and chained attacks.** Scanners don't find these. Keep human pentesting.
- **Supply-chain and secret leaks.** Those belong at PR and build time, where the cost of finding them is lowest.
- **A staging environment nobody maintains.** The pattern makes staging more important, not less.

## Prior art

Soak Gate combines well-known practices: bake time and staged deployment pipelines, progressive delivery with automated canary analysis (for example Spinnaker's Kayenta and Argo Rollouts analysis), and DAST in CI with tools such as OWASP ZAP. The contribution is the framing (deep security checks belong in the soak window, for AI-written code) and a set of defaults that keep the gate from being bypassed.
