# Dependency security notes

The CI dependency audit covers the optional runtime packages in `requirements-optional.txt` and their transitive dependencies.

The current report includes `CVE-2026-137940` in Pillow, which is pulled in transitively by ReportLab. The advisory concerns Pillow's ImageMath integer divide/modulo operations on specially crafted image data. This project does not import Pillow or invoke ImageMath; its PDF export uses ReportLab's document-generation API. The advisory currently has no upstream fixed PyPI version, so CI temporarily suppresses only this CVE while continuing to fail on other known vulnerabilities. Reassess and remove this exception once a fixed release is available or if the application begins processing untrusted images through Pillow.
