# Required GitHub branch protection

The active **DGTS** ruleset targets all branches (`~ALL`) but currently contains only deletion and non-fast-forward protections. It does not require pull requests, reviews, or passing status checks. The connected GitHub integration cannot administer rulesets (the branch-protection administration endpoint returns HTTP 403), so these repository settings must be applied by an administrator in GitHub.

## Recommended rules for `main`

1. Keep enforcement **Active** and target only `main` for the required-review and required-check policy.
2. Require a pull request before merging.
3. Require at least one approving review; dismiss stale approvals when new commits are pushed. Where available, require approval from someone other than the last pusher.
4. Require these checks after confirming their exact names in the latest pull-request checks:
   - `Security gate` — Python 3.9–3.12 tests, dependency audit, and Pillow-exception watch.
   - `Analyze (python)` and `Analyze (actions)` — the CodeQL default-setup analysis jobs currently reported on the main commit.
5. Require branches to be up to date before merging.
6. Preserve deletion and non-fast-forward protections.
7. Do not add routine bypass actors. Keep administrator bypass disabled unless an explicitly documented emergency process requires it.

A required CodeQL check confirms that analysis ran successfully. **It does not guarantee zero CodeQL alerts and does not automatically fail just because an alert exists.** Review and triage alerts separately in **Security → Code scanning** before merge. If a policy that blocks merges on new/high-severity findings is required, implement and validate a dedicated alert-policy gate; do not assume the built-in analysis status provides that behavior.

## Apply in GitHub

Open **Settings → Rules → Rulesets → DGTS → Edit rules**. Add the pull-request and review requirements, add the exact status-check names shown on a current PR, enable **Require branches to be up to date before merging**, and save.

If the existing ruleset editor does not offer required status checks, create an active ruleset targeting `main` and configure the same controls. Avoid overlapping rulesets unless necessary.

## Verify

After saving, confirm the rules are listed in the ruleset. Open a test pull request and verify that direct pushes are restricted and merging is blocked until the required review and checks pass. A workflow file or this guide alone does not enforce branch protection; the settings change is mandatory.

## Release policy

Before publishing a release, manually run **Actions → Release dependency security gate → Run workflow** on the release candidate. This workflow intentionally runs `pip-audit --strict` with **no ignored advisories**. It must pass before publishing. A release-triggered run is also retained as a post-publication audit signal, but it does not replace the pre-release manual gate.
