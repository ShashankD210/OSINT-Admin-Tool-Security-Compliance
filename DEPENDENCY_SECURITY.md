# Dependency security notes

The regular CI dependency audit covers the optional runtime packages in `requirements-optional.txt` and their transitive dependencies. Dependabot checks GitHub Actions and Python dependencies weekly. Review updates and merge only after CI passes and the resulting dependency tree has been assessed.

## dnspython interpreter compatibility

The project currently declares Python 3.9+ support and tests Python 3.9–3.12. Do not raise the dependency floor to `dnspython>=2.9.2`: upstream PyPI metadata for 2.9.2 requires Python 3.11 or newer, which would make the optional dependency set uninstallable on Python 3.9 and 3.10. The requirements floor is therefore `dnspython>=2.7.0`, which is compatible with Python 3.9. Pip resolves the newest release whose upstream `Requires-Python` metadata matches the active interpreter (2.7.x on Python 3.9, 2.8.x on Python 3.10, and 2.9.2+ on Python 3.11+). Revisit this floor when the project's supported Python matrix changes. Sources: [dnspython 2.7.0 on PyPI](https://pypi.org/project/dnspython/2.7.0/) and [dnspython 2.9.2 on PyPI](https://pypi.org/project/dnspython/2.9.2/).

## Temporary Pillow advisory exception

The regular CI audit currently ignores only `CVE-2026-137940`, a Pillow ImageMath integer-division/modulo advisory pulled in transitively by ReportLab. The application does not import Pillow or invoke ImageMath; PDF export uses ReportLab's document-generation API. This is a narrowly scoped, temporary exception, not a declaration that the dependency is safe.

- Re-check the upstream advisory and affected/fixed version range before every release. The upstream GitHub Advisory Database currently lists **no patched PyPI versions** for this CVE; do not infer that a downstream Linux distribution backport is a safe PyPI release. [GitHub advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9).
- Do not guess at a fixed version based on an unverified third-party claim. Confirm the fix in the upstream Pillow security advisory or release notes and verify the resolved dependency tree.
- Remove `--ignore-vuln CVE-2026-137940` from `.github/workflows/security.yml` as soon as a verified safe dependency resolution is available.
- The regular **Security checks** workflow runs a Pillow-exception watch on every push, pull request, and weekly schedule. It inspects pip-audit JSON and fails closed if the CVE is no longer reported, if pip-audit reports any fixed version, or if the audit output cannot be parsed. The normal **Security gate** includes this watch.
- The **Release dependency security gate** runs `pip-audit --strict -r requirements-optional.txt` with no ignored advisories. Run it manually against the release candidate before publishing. It will intentionally fail while the unresolved advisory remains, preventing a clean pre-release sign-off.
- If the application ever begins processing untrusted images through Pillow, reassess this exception immediately and do not rely on the current non-use rationale.

## Static analysis

GitHub's built-in CodeQL default setup is enabled for Python and GitHub Actions. CodeQL analysis runs through GitHub's default-setup workflows; the repository's **Security checks** workflow separately runs the Python 3.9–3.12 test matrix, dependency vulnerability audit, Pillow advisory exception watch, and aggregate Security gate. Check the latest `main` commit in **Actions** and its commit checks before relying on the current CI status; do not treat a previously successful run as evidence that a later commit has passed. A successful analysis confirms that scanning completed, but it **does not mean there are zero alerts** and should not be treated as an alert-free security gate.

An earlier scan reported three high-severity alerts. Their current open/closed state could not be independently verified through the available GitHub integration. Review each finding in **Security → Code scanning**, resolve it where practical, or document an explicit risk acceptance with an owner and review date. Do not infer that an alert is fixed solely because a later scan succeeded.

Do not add a second advanced CodeQL workflow while default setup is enabled. If the repository later switches from default to advanced setup, disable default setup first and pin all action references to full commit SHAs.

## CI supply-chain controls

GitHub Actions are pinned to full commit SHAs rather than mutable major-version tags. Dependabot checks these pinned action references weekly. The test matrix uses Ubuntu 24.04 because the GitHub-hosted Ubuntu 26.04 image did not provide the Python 3.9 runtime required by the declared compatibility matrix.

## Workflow token permissions

The security workflow denies all `GITHUB_TOKEN` permissions by default and grants `contents: read` only to jobs that check out repository content. CodeQL receives only the read permissions it needs plus `security-events: write` to publish analysis results. Keep future jobs permission-free unless a documented task requires a specific additional permission.

## Dashboard exposure boundary

The dashboard bind address is the fixed loopback address `127.0.0.1`; the application exposes no host-binding override. It is a single-operator local service protected by a token, not an identity-aware multi-user application. Do not expose it through a reverse proxy, tunnel, container port mapping, or shared network. A network deployment requires a separate design with a trusted identity provider, per-user authorization/RBAC, secure sessions, CSRF defenses, TLS termination, and attributable audit logs.

## Dashboard security validation

The HTTP-level test suite covers authentication, request content type and size, malformed JSON handling, successful authenticated scans, security headers, invalid domain rejection, and the loopback bind policy. Tests stub scan internals so CI does not contact external OSINT services or write real target data.
