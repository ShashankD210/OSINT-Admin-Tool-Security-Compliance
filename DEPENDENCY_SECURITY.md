# Dependency security notes

The regular CI dependency audit covers the optional runtime packages in `requirements-optional.txt` and their transitive dependencies. Dependabot checks GitHub Actions and Python dependencies weekly. Review updates and merge only after CI passes and the resulting dependency tree has been assessed.

## Temporary Pillow advisory exception

The regular CI audit currently ignores only `CVE-2026-137940`, a Pillow ImageMath integer-division/modulo advisory pulled in transitively by ReportLab. The application does not import Pillow or invoke ImageMath; PDF export uses ReportLab's document-generation API. This is a narrowly scoped, temporary exception, not a declaration that the dependency is safe.

- Re-check the upstream advisory and affected/fixed version range before every release. The upstream GitHub Advisory Database currently lists **no patched PyPI versions** for this CVE; do not infer that a downstream Linux distribution backport is a safe PyPI release. [GitHub advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9).
- Do not guess at a fixed version based on an unverified third-party claim. Confirm the fix in the upstream Pillow security advisory or release notes and verify the resolved dependency tree.
- Remove `--ignore-vuln CVE-2026-137940` from `.github/workflows/security.yml` as soon as a verified safe dependency resolution is available.
- The regular **Security checks** workflow now runs a Pillow-exception watch on every push, pull request, and weekly schedule. It inspects pip-audit JSON and fails closed if the CVE is no longer reported, if pip-audit reports any fixed version, or if the audit output cannot be parsed. This forces removal of the exception as soon as the advisory is fixed or no longer applies. The normal `Security gate` includes this watch.
- The **Release dependency security gate** runs `pip-audit --strict -r requirements-optional.txt` with no ignored advisories. Run it manually against the release candidate before publishing. It will intentionally fail while the unresolved advisory remains, preventing a clean pre-release sign-off.
- If the application ever begins processing untrusted images through Pillow, reassess this exception immediately and do not rely on the current non-use rationale.

## Static analysis

GitHub's built-in CodeQL default setup is already enabled and is producing CodeQL check results for pull requests. Do not add a second advanced CodeQL workflow while default setup is enabled: GitHub rejects SARIF uploads from the advanced workflow in that configuration. Review and triage CodeQL findings before merging. The latest CodeQL check on the current pull-request head completed with failure and reported **three new high-severity alerts**. The previously reported polynomial-time domain-validation regex was replaced with bounded per-label checks; the current alerts must still be reviewed individually under **Security → Code scanning** and resolved or explicitly risk-accepted before merge. The branch protection guide requires the built-in `CodeQL` check as well as the `Security gate`. If the repository later switches from default to advanced setup, disable default setup first and pin all action references to full commit SHAs.

## CI supply-chain controls

GitHub Actions are pinned to full commit SHAs rather than mutable major-version tags. Dependabot checks these pinned action references weekly. The test matrix uses Ubuntu 24.04 because the GitHub-hosted Ubuntu 26.04 image did not provide the Python 3.9 runtime required by the declared compatibility matrix.

## Workflow token permissions

The security workflow denies all `GITHUB_TOKEN` permissions by default and grants `contents: read` only to jobs that check out repository content. CodeQL receives only the read permissions it needs plus `security-events: write` to publish analysis results. Keep future jobs permission-free unless a documented task requires a specific additional permission.

## Dashboard exposure boundary

The dashboard bind address is the fixed loopback address `127.0.0.1`; the application exposes no host-binding override. It is a single-operator local service protected by a token, not an identity-aware multi-user application. Do not expose it through a reverse proxy, tunnel, container port mapping, or shared network. A network deployment requires a separate design with a trusted identity provider, per-user authorization/RBAC, secure sessions, CSRF defenses, TLS termination, and attributable audit logs.

## Dashboard security validation

The HTTP-level test suite covers authentication, request content type and size, malformed JSON handling, successful authenticated scans, security headers, invalid domain rejection, and the loopback bind policy. Tests stub scan internals so CI does not contact external OSINT services or write real target data.
