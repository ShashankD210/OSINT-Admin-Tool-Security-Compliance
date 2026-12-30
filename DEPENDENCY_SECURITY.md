# Dependency security notes

The CI dependency audit covers the optional runtime packages in `requirements-optional.txt` and their transitive dependencies. Dependabot is configured to check GitHub Actions and Python dependencies weekly and open bounded update pull requests. Review and merge updates only after CI passes and the resulting dependency tree has been assessed.

The current audit exception is limited to `CVE-2026-137940` in Pillow, pulled in transitively by ReportLab. The project does not import Pillow or invoke ImageMath; its PDF export uses ReportLab's document-generation API. CI suppresses only this advisory while continuing to fail on other known vulnerabilities. Keep this exception temporary: verify the current upstream advisory and fixed-version status before each release, remove the ignore as soon as a safe dependency resolution is available, and reassess immediately if the application starts processing untrusted images through Pillow.

## CI supply-chain controls

GitHub Actions are pinned to full commit SHAs rather than mutable major-version tags. Dependabot checks these pinned action references weekly. The test matrix uses Ubuntu 24.04 because the GitHub-hosted Ubuntu 26.04 image did not provide the Python 3.9 runtime required by the declared compatibility matrix.

## Workflow token permissions

The security workflow denies all `GITHUB_TOKEN` permissions by default and grants `contents: read` only to jobs that check out repository content. Keep future jobs permission-free unless a documented task requires a specific additional permission; grant that permission only to the job that needs it.

## Dashboard security validation

The test suite includes HTTP-level checks for authentication, request content type and size, malformed JSON handling, successful authenticated scans, and browser-facing security headers. These tests stub the scan implementation so CI does not contact external OSINT services or write real target data.
