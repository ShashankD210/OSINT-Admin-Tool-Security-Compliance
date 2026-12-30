# Required GitHub branch protection

The repository currently has an active ruleset named **DGTS**. Its inspected configuration prevents branch deletion and non-fast-forward updates, but it does not require successful status checks. The GitHub integration used for this change has read-only access to rulesets and cannot update repository administration settings.

Apply the following settings to the existing ruleset (or create a ruleset targeting the default branch, `main`):

1. Target branch: `main`.
2. Enforcement: **Active**.
3. Require a pull request before merging.
4. Require these status checks:
   - `Security gate` — unit-test matrix plus the regular dependency audit.
   - `CodeQL analysis` — CodeQL security-extended analysis.
5. Require branches to be up to date before merging.
6. Keep deletion and non-fast-forward protections enabled.
7. Do not add bypass actors for routine contributors. Keep administrator bypass disabled unless an explicitly documented emergency process requires it.

## Apply in GitHub

Open **Settings → Rules → Rulesets → DGTS → Edit rules**. Under **Require status checks to pass**, add the two exact check names above, enable **Require branches to be up to date before merging**, then save the ruleset.

If the existing ruleset editor does not offer required status checks, create a new active branch ruleset targeting `main` and configure the same controls. Avoid creating a second overlapping ruleset unless necessary.

## Verify

After saving, open the ruleset and confirm the two checks are listed. Open a test pull request and verify that merging is blocked until both checks pass. A workflow file alone does not enforce branch protection; this settings change is mandatory.

## Release policy

Before publishing a release, manually run **Actions → Release dependency security gate → Run workflow** on the release candidate. This workflow intentionally runs `pip-audit --strict` with **no ignored advisories**. It must pass before publishing. A release-triggered run is also retained as a post-publication audit signal, but it does not replace the pre-release manual gate.
