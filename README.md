# OSINT Admin Tool — Security & Compliance

A self-service CLI and local web dashboard for security/compliance admins to assess the **public attack surface and exposure** of assets they are authorized to assess (their own organization's domains, subdomains, and corporate email domain).

It only queries public, passive data sources — it does **not** scan, port-probe, brute-force, or actively touch third-party infrastructure.

> **Scope / Authorized Use Only**
> - Use this only against domains/assets you own or have written authorization to assess.
> - Do NOT point this at third parties, competitors, or individuals without consent. That is outside the intended use of this tool.

## Features

1. **Subdomain / certificate exposure** — queries [crt.sh](https://crt.sh/) (Certificate Transparency logs). Query failures are reported cleanly in the report and do not corrupt history files.
2. **DNS record exposure** — standard DNS resolution for A records and reverse DNS
3. **WHOIS registration exposure** — registrar, dates, and name servers via `python-whois`
4. **Breach exposure** (optional) — [Have I Been Pwned](https://haveibeenpwned.com/) domain search (requires your own HIBP API key)
5. **Email security posture** — SPF, DMARC, and DKIM-selector presence checks
6. **TLS certificate expiry** — live certificate expiry date from the target domain
7. **Compliance report export** — timestamped Markdown report combining all findings, plus optional JSON and PDF export
8. **Run history + diffing** — each scan is saved to `./osint_history/` and compared against the previous run for the same domain, so new subdomains/changes are flagged in readable comma-separated lists
9. **Scheduling hint** — prints a ready-to-use cron line for recurring scans. Output directories (e.g. `reports/`) are created automatically.

## Prerequisites

- Python 3.9+
- No API keys are hardcoded

### Optional dependencies

| Feature | Dependency | Install |
|---------|-----------|---------|
| WHOIS | `python-whois` | `pip install python-whois --break-system-packages` |
| Email security DNS lookups | `dnspython` | `pip install dnspython --break-system-packages` |
| PDF export | `reportlab` | `pip install reportlab --break-system-packages` |

### Optional environment variables

| Variable | Purpose |
|----------|---------|
| `HIBP_API_KEY` | Enables the Have I Been Pwned breach panel. Get a key at https://haveibeenpwned.com/API/Key |
| `DASHBOARD_TOKEN` | Fixed token for the local web dashboard. If unset, a random token is generated on each `serve` run |
| `OSINT_HISTORY_RETENTION_DAYS` | Number of days to retain local JSON scan history (default: `90`; `0` disables automatic pruning) |

## Security and local data hygiene

- Domain inputs are normalized and validated before lookups; URLs, IP literals, ports, and paths are rejected. Certificate Transparency results are filtered to the requested domain and its subdomains.
- The dashboard bind address is fixed to `127.0.0.1` (loopback); there is no command-line option to expose it on a LAN or public interface. Scan requests use `X-Dashboard-Token` in a POST request header; tokens are never placed in URLs. Do not put it behind a public reverse proxy or tunnel.
- Dashboard requests are limited to 10 per client IP per 60 seconds, and JSON scan requests are capped at 4 KiB. External Certificate Transparency and breach API responses have 2 MiB and 5 MiB read limits, respectively.
- JSON audit events are written to stderr; credentials and request bodies are never logged.
- This is a single-operator local tool, not a multi-user service. Keep it loopback-only and do not expose it on a shared network, reverse proxy, or tunnel. Before multi-user use, implement trusted identity, explicit roles, secure sessions, CSRF protections, and per-user audit trails.
- JSON scan history is pruned after 90 days by default. Set `OSINT_HISTORY_RETENTION_DAYS` to change this, or `0` to disable pruning. Back up only to an access-controlled, encrypted location; apply the same retention policy to backups and test restores periodically.
- Scan reports and history can contain sensitive asset inventory. Keep them out of source control and protect local backups.
- Generated reports, scan history, Python bytecode, and local environment files are excluded by `.gitignore`.

Security automation uses GitHub's already-enabled built-in CodeQL default setup for Python, a Python 3.9–3.12 test matrix, a dependency audit, and a weekly guard that detects when the temporary Pillow advisory exception can be removed. A separate strict release dependency audit has no advisory ignores. Before publishing a release, manually run the **Release dependency security gate** from the Actions tab; it must pass. See [dependency security notes](DEPENDENCY_SECURITY.md) and [required branch protection](.github/BRANCH_PROTECTION.md) for merge and release controls.

Run the test suite with:

```bash
python3 -m unittest discover -s tests -v
```

## Installation

Clone or copy `osint_admin_tool.py` to your machine. No package install is required for basic usage:

```bash
python3 osint_admin_tool.py --help
```

Install optional dependencies as needed:

```bash
pip install python-whois dnspython reportlab --break-system-packages
```

## Usage

### CLI scan

Run a scan and see the full report in your terminal. Markdown, JSON, and HTML reports are written automatically:

```bash
python3 osint_admin_tool.py scan --domain example.com --email-domain example.com --out report.md
```

Arguments:

- `--domain` — Domain to assess (subdomains, DNS, WHOIS, email security, TLS)
- `--email-domain` — Corporate email domain for breach check
- `--out` — Output Markdown file path (default: `report.md`). Parent directories are created automatically.
- `--pdf` — Also write a `.pdf` version (requires `reportlab`)

You must provide at least `--domain` or `--email-domain`.

After each scan the terminal displays the full Markdown report, and three files are written next to `--out`:
- `report.md` — Markdown report
- `report.json` — Structured data
- `report.html` — Styled HTML report

### Local web dashboard

Launch a token-protected local web dashboard:

```bash
python3 osint_admin_tool.py serve
```

Then open:

```
http://127.0.0.1:8787
```

Paste the token printed by the server into the dashboard password field. It is sent only in the `X-Dashboard-Token` request header.

### Recurring scans (cron)

Print a ready-to-use cron line:

```bash
python3 osint_admin_tool.py cron-hint --domain example.com --email-domain example.com --schedule "0 6 * * 1"
```

Add the printed line via `crontab -e`. Each run is auto-diffed against the previous one for that domain (stored in `./osint_history/`), so the report flags new/removed subdomains.

## Data sources

| Module | Source | Notes |
|--------|--------|-------|
| Subdomains | [crt.sh](https://crt.sh/) | Public Certificate Transparency logs |
| DNS | System resolver | A records + reverse DNS |
| WHOIS | `python-whois` | Registrar, creation/expiry, name servers |
| Breach | [Have I Been Pwned](https://haveibeenpwned.com/) | Optional; needs `HIBP_API_KEY` |
| Email security | DNS TXT records | SPF, DMARC, DKIM default selector |
| TLS | Live TLS handshake | Expiry and issuer from port 443 |

## History & diffing

Scan results are saved to `./osint_history/<domain>.json`. Each new scan compares the current subdomain list against the previous run and reports:

- **New** subdomains discovered since last run
- **Removed** subdomains no longer present

## Output formats

After each scan, the report is shown in the terminal and written in three formats:

- **Markdown** (`.md`): human-readable report, also printed to terminal
- **JSON** (`.json`): structured data for automation
- **HTML** (`.html`): styled report for browser viewing

Optional:

- **PDF** (`.pdf`): printable report (requires `reportlab`, use `--pdf`)

## Notes

- All data comes from public, passive sources only.
- No active scanning, credential testing, or third-party targeting is performed.
- This tool should only be run against assets you are authorized to assess.
