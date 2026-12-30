# Required GitHub branch protection

The repository currently has an active ruleset named **DGTS** targeting all branches (`~ALL`). Its inspected configuration contains only deletion and non-fast-forward protections; it does not require pull requests, reviews, or successful status checks. The GitHub integration used for this change has read-only access to rulesets, and the branch-protection administration endpoint returns HTTP 403, so repository-level enforcement cannot be saved through this connection.

Apply the following settings to the existing ruleset (or create a ruleset targeting the default branch, `main`):

1. Target branch: `main`.
2. Enforcement: **Active**.
3. Require a pull request before merging.
4. Require both status checks:
   - `Security gate` — the Python 3.9–3.12 test matrix, regular dependency audit, and automatic Pillow-exception watch must pass.
   - `CodeQL` — GitHub's built-in CodeQL default-setup result. This check should block merging while unresolved alerts cause it to fail.
5. Require branches to be up to date before merging.
6. Keep deletion and non-fast-forward protections enabled.
7. Require at least one approving review where repository collaboration permits it; dismiss stale approvals when new commits are pushed.
8. Do not add bypass actors for routine contributors. Keep administrator bypass disabled unless an explicitly documented emergency process requires it.

## Apply in GitHub

Open **Settings → Rules → Rulesets → DGTS → Edit rules**. Under **Require status checks to pass**, add the exact check names `Security gate` and `CodeQL`, enable **Require branches to be up to date before merging**, and enable the pull-request review requirement. Then save the ruleset.

If the existing ruleset editor does not offer required status checks, create a new active branch ruleset targeting `main` and configure the same controls. Avoid creating a second overlapping ruleset unless necessary.

## Code scanning

GitHub's built-in CodeQL default setup is already enabled for this repository. Its CodeQL check is visible on pull requests and has reported high-severity alerts for this PR. Do not add a second advanced CodeQL workflow unless the default setup is deliberately disabled first; GitHub rejects SARIF uploads when both setups are active. Review the open findings in **Security → Code scanning** before merging, resolve them where practical, and document any accepted residual risk.

## Verify

After saving, open the ruleset and confirm both `Security gate` and `CodeQL` are listed. Open a test pull request and verify that merging is blocked until it passes. A workflow file alone does not enforce branch protection; this settings change is mandatory.

## Release policy

Before publishing a release, manually run **Actions → Release dependency security gate → Run workflow** on the release candidate. This workflow intentionally runs `pip-audit --strict` with **no ignored advisories**. It must pass before publishing. A release-triggered run is also retained as a post-publication audit signal, but it does not replace the pre-release manual gate.
