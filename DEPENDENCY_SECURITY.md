# Dependency security notes

The CI dependency audit covers the optional runtime packages in `requirements-optional.txt` and their transitive dependencies.

The current report includes `CVE-2026-137940` in Pillow, which is pulled in transitively by ReportLab. The advisory concerns Pillow's ImageMath integer divide/modulo operations on specially crafted image data. This project does not import Pillow or invoke ImageMath; its PDF export uses ReportLab's document-generation API. The advisory currently has no upstream fixed PyPI version, so CI temporarily suppresses only this CVE while continuing to fail on other known vulnerabilities. Reassess and remove this exception once a fixed release is available or if the application begins processing untrusted images through Pillow.

## CI supply-chain controls

GitHub Actions are pinned to full commit SHAs rather than mutable major-version tags. The test matrix uses Ubuntu 24.04 because the GitHub-hosted Ubuntu 26.04 image does not currently provide the Python 3.9 runtime required by the declared compatibility matrix. Review action SHAs periodically against upstream releases and update only after verifying the release and commit.
