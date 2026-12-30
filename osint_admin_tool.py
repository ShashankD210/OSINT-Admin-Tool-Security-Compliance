#!/usr/bin/env python3
"""
OSINT Admin Dashboard — Security & Compliance
================================================

PURPOSE
-------
A self-service tool for security/compliance admins to assess the PUBLIC
attack surface and exposure of assets THEY ARE AUTHORIZED TO ASSESS
(their own organization's domains, subdomains, and corporate email
domain). It only queries public, passive data sources — it does not
scan, port-probe, brute-force, or actively touch third-party infrastructure.

SCOPE / AUTHORIZED USE ONLY
----------------------------
- Use this only against domains/assets you own or have written
  authorization to assess.
- Do NOT point this at third parties, competitors, or individuals
  without consent. That is outside the intended use of this tool.

MODULES
-------
1. Subdomain / certificate exposure  -> crt.sh (Certificate Transparency logs)
2. DNS record exposure               -> standard DNS resolution
3. WHOIS registration exposure       -> python-whois (if installed) or
                                         a manual-lookup pointer if not
4. Breach exposure (optional)        -> Have I Been Pwned domain search
                                         (requires YOUR OWN HIBP API key,
                                         set via env var HIBP_API_KEY;
                                         module is skipped if not provided)
5. Email security posture            -> SPF / DMARC / DKIM-selector presence
                                         (common compliance audit checks)
6. TLS certificate expiry            -> checks the live cert's expiry date
7. Compliance report export          -> writes a timestamped Markdown
                                         report combining all findings,
                                         plus optional JSON and PDF export
8. Run history + diffing             -> each scan is saved to ./osint_history/
                                         and compared against the previous
                                         run for the same domain, so new
                                         subdomains/changes are flagged
9. Scheduling                        -> not built as a background daemon
                                         (fragile across restarts); instead
                                         the tool prints a ready-to-use
                                         cron line for recurring scans

USAGE
-----
CLI:
    python3 osint_admin_tool.py scan --domain example.com --email-domain example.com --out report.md --pdf

Local web dashboard (protected by a token):
    python3 osint_admin_tool.py serve
    then open http://127.0.0.1:8787 and enter the startup token in the page

Recurring scans:
    python3 osint_admin_tool.py cron-hint --domain example.com

No API keys are hardcoded. Set HIBP_API_KEY as an environment variable
if you have one; the breach panel is skipped otherwise.

Scan output:
    - Full report is printed to the terminal
    - Markdown (.md), JSON (.json), and HTML (.html) files are written automatically
    - PDF (.pdf) is optional (requires reportlab)
"""

import argparse
import datetime
import http.server
import json
import logging
import os
import re
import hmac
import secrets
import shlex
import threading
import time
import socket
import socketserver
import ssl
import sys
import urllib.request
import urllib.error
import urllib.parse
from typing import Optional

HIBP_API_KEY_ENV = "HIBP_API_KEY"
DASHBOARD_TOKEN_ENV = "DASHBOARD_TOKEN"
DASHBOARD_BIND_HOST = "127.0.0.1"  # Keep the local dashboard off network interfaces.
HISTORY_DIR = "osint_history"
MAX_REQUEST_BODY_BYTES = 4096
RATE_LIMIT_REQUESTS = 10
RATE_LIMIT_WINDOW_SECONDS = 60
def _configured_retention_days() -> int:
    try:
        value = int(os.environ.get('OSINT_HISTORY_RETENTION_DAYS', '90'))
        if value < 0: raise ValueError
        return value
    except (TypeError, ValueError):
        logging.warning('Invalid OSINT_HISTORY_RETENTION_DAYS; using the 90-day default.')
        return 90

HISTORY_RETENTION_DAYS = _configured_retention_days()
MAX_CT_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_HIBP_RESPONSE_BYTES = 5 * 1024 * 1024
logging.basicConfig(level=logging.INFO, format="%(message)s")
AUDIT_LOGGER = logging.getLogger("osint.audit")
AUDIT_LOGGER.setLevel(logging.INFO)


def audit_event(action: str, outcome: str, client_ip: str, **details):
    event = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "action": action, "outcome": outcome, "client_ip": client_ip}
    event.update(details)
    AUDIT_LOGGER.info(json.dumps(event, sort_keys=True))


class RateLimiter:
    def __init__(self, limit: int = RATE_LIMIT_REQUESTS, window: int = RATE_LIMIT_WINDOW_SECONDS):
        self.limit, self.window, self._events, self._lock = limit, window, {}, threading.Lock()

    def allow(self, key: str, now: Optional[float] = None) -> bool:
        current = time.monotonic() if now is None else now
        with self._lock:
            recent = [stamp for stamp in self._events.get(key, []) if current - stamp < self.window]
            allowed = len(recent) < self.limit
            if allowed: recent.append(current)
            self._events[key] = recent
            return allowed


def prune_history(retention_days: int = HISTORY_RETENTION_DAYS, now: Optional[float] = None) -> int:
    if retention_days <= 0 or not os.path.isdir(HISTORY_DIR): return 0
    cutoff = (time.time() if now is None else now) - retention_days * 86400
    removed = 0
    for entry in os.scandir(HISTORY_DIR):
        if entry.is_file(follow_symlinks=False) and entry.name.endswith(".json"):
            try:
                if entry.stat(follow_symlinks=False).st_mtime < cutoff:
                    os.unlink(entry.path); removed += 1
            except FileNotFoundError: continue
    return removed


def validate_domain(domain: str) -> str:
    """Normalize a DNS hostname and reject URLs, IPs, ports, and paths."""
    value = (domain or "").strip().rstrip(".").lower()
    if not value:
        return ""
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid domain name.") from exc
    labels = value.split(".")
    valid_labels = (
        len(value) <= 253
        and len(labels) >= 2
        and all(
            0 < len(label) <= 63
            and label[0].isalnum()
            and label[-1].isalnum()
            and all(char.isalnum() or char == "-" for char in label)
            for label in labels
        )
        and 2 <= len(labels[-1]) <= 63
        and labels[-1].isalpha()
    )
    if not valid_labels:
        raise ValueError("Enter a valid fully qualified domain name (for example, example.com).")
    return value


def validate_cron_schedule(schedule: str) -> str:
    """Accept a conservative five-field cron expression with no shell syntax."""
    fields = (schedule or '').split()
    if len(fields) != 5 or any(not re.fullmatch(r'[0-9*/,-]+', field) for field in fields):
        raise ValueError('Schedule must contain five cron fields using only digits, *, /, commas, and hyphens.')
    return ' '.join(fields)

def filter_in_scope_subdomains(domain: str, names: list) -> list:
    """Keep only valid hostnames equal to or beneath the requested domain."""
    base = validate_domain(domain)
    scoped = set()
    for raw_name in names:
        candidate = str(raw_name).strip().lower().rstrip('.')
        if not candidate or '*' in candidate: continue
        try: hostname = validate_domain(candidate)
        except ValueError: continue
        if hostname == base or hostname.endswith('.' + base): scoped.add(hostname)
    return sorted(scoped)

# ----------------------------------------------------------------------
# Module 1: Subdomain exposure via Certificate Transparency (crt.sh)
# ----------------------------------------------------------------------
def get_subdomains(domain: str) -> dict:
    """Query crt.sh (public Certificate Transparency log aggregator) for
    certificates issued to the domain, revealing publicly known subdomains.
    Returns a dict with 'subdomains' list and optional 'error' string."""
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "osint-admin-tool/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read(MAX_CT_RESPONSE_BYTES + 1)
        if len(raw) > MAX_CT_RESPONSE_BYTES:
            raise ValueError("Certificate Transparency response exceeded the 2 MiB safety limit.")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, list):
            raise ValueError("Unexpected Certificate Transparency response format.")
        names = []
        for entry in data:
            if isinstance(entry, dict): names.extend(str(entry.get("name_value", "")).split("\n"))
        return {"subdomains": filter_in_scope_subdomains(domain, names)}
    except Exception as e:
        return {"subdomains": [], "error": f"could not query crt.sh: {e}"}


# ----------------------------------------------------------------------
# Module 2: DNS record exposure
# ----------------------------------------------------------------------
def get_dns_info(domain: str) -> dict:
    info = {}
    try:
        info["A_records"] = list({addr[4][0] for addr in socket.getaddrinfo(domain, None, socket.AF_INET)})
    except Exception as e:
        info["A_records"] = [f"[error] {e}"]
    try:
        info["reverse_dns"] = socket.gethostbyaddr(info["A_records"][0])[0] if info["A_records"] and not str(info["A_records"][0]).startswith("[error]") else "n/a"
    except Exception:
        info["reverse_dns"] = "n/a"
    return info


# ----------------------------------------------------------------------
# Module 3: WHOIS registration exposure
# ----------------------------------------------------------------------
def get_whois_info(domain: str) -> dict:
    try:
        import whois  # python-whois package
        w = whois.whois(domain)
        return {
            "registrar": str(w.registrar),
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": str(w.name_servers),
        }
    except ImportError:
        return {"note": "python-whois not installed. Run: pip install python-whois --break-system-packages"}
    except Exception as e:
        return {"error": str(e)}


# ----------------------------------------------------------------------
# Module 4: Breach exposure via HaveIBeenPwned (optional, needs own key)
# ----------------------------------------------------------------------
def get_breach_info(email_domain: str) -> dict:
    api_key = os.environ.get(HIBP_API_KEY_ENV)
    if not api_key:
        return {"skipped": "No HIBP_API_KEY set. Get one at https://haveibeenpwned.com/API/Key "
                            "and set it as an environment variable to enable this panel."}
    url = f"https://haveibeenpwned.com/api/v3/breacheddomain/{urllib.parse.quote(email_domain)}"
    req = urllib.request.Request(url, headers={
        "hibp-api-key": api_key,
        "User-Agent": "osint-admin-tool/1.0",
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read(MAX_HIBP_RESPONSE_BYTES + 1)
        if len(raw) > MAX_HIBP_RESPONSE_BYTES:
            return {"error": "Have I Been Pwned response exceeded the 5 MiB safety limit."}
        return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"result": "No breached accounts found for this domain."}
        return {"error": f"HTTP {e.code}: {e.reason}"}
    except Exception as e:
        return {"error": str(e)}


# ----------------------------------------------------------------------
# Module 5: Email security posture (SPF / DMARC / DKIM presence)
# ----------------------------------------------------------------------
def get_email_security(domain: str) -> dict:
    """Checks for the presence of SPF and DMARC TXT records, which are
    standard items on most security compliance checklists (e.g. SOC 2,
    ISO 27001 email-spoofing controls). Does not attempt DKIM discovery
    beyond the default selector, since selectors are arbitrary.

    Tries dnspython first (portable, no external binary required), then
    falls back to the `nslookup` command if dnspython isn't installed,
    and reports clearly if neither path works rather than failing silently."""

    def _txt_records(name: str) -> list:
        # Preferred path: dnspython (pip install dnspython --break-system-packages)
        try:
            import dns.resolver
            answers = dns.resolver.resolve(name, "TXT", lifetime=10)
            return [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
        except ImportError:
            pass
        except Exception:
            return []
        # Fallback path: nslookup binary, if present on the system
        try:
            import subprocess
            proc = subprocess.run(["nslookup", "-type=TXT", name], capture_output=True, text=True, timeout=10)
            return [proc.stdout]
        except FileNotFoundError:
            raise RuntimeError("no DNS TXT lookup method available (install dnspython: "
                                "pip install dnspython --break-system-packages)")
        except Exception:
            return []

    result = {"spf": "not found", "dmarc": "not found", "dkim_default_selector": "not checked"}
    try:
        spf_txts = _txt_records(domain)
        if any("v=spf1" in t for t in spf_txts):
            result["spf"] = "present"

        dmarc_txts = _txt_records(f"_dmarc.{domain}")
        if any("v=DMARC1" in t for t in dmarc_txts):
            result["dmarc"] = "present"

        dkim_txts = _txt_records(f"default._domainkey.{domain}")
        result["dkim_default_selector"] = ("present" if any("v=DKIM1" in t for t in dkim_txts)
                                            else "not found (may use a non-default selector)")
    except RuntimeError as e:
        result["error"] = str(e)
    except Exception as e:
        result["error"] = str(e)
    return result


# ----------------------------------------------------------------------
# Module 6: TLS certificate expiry
# ----------------------------------------------------------------------
def get_tls_cert_info(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter", "unknown")
        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
        days_left = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
        return {
            "issuer": dict(x[0] for x in cert.get("issuer", [])),
            "expires": not_after,
            "days_until_expiry": days_left,
            "flag": "EXPIRING SOON" if days_left < 30 else "ok",
        }
    except Exception as e:
        return {"error": str(e)}


# ----------------------------------------------------------------------
# Run history + diffing
# ----------------------------------------------------------------------
def _history_path(domain: str) -> str:
    os.makedirs(HISTORY_DIR, exist_ok=True)
    safe = domain.replace("/", "_")
    return os.path.join(HISTORY_DIR, f"{safe}.json")


def load_previous_run(domain: str) -> Optional[dict]:
    path = _history_path(domain)
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            return None
    return None


def save_run(domain: str, data: dict):
    with open(_history_path(domain), "w") as f:
        json.dump(data, f, indent=2, default=str)
    prune_history()


def diff_subdomains(previous: Optional[dict], current_subs: list) -> dict:
    if not previous:
        return {"new": current_subs, "removed": [], "note": "no previous run to compare against"}
    prev_subs = set(previous.get("subdomains", []))
    curr_subs = set(current_subs)
    return {
        "new": sorted(curr_subs - prev_subs),
        "removed": sorted(prev_subs - curr_subs),
    }


# ----------------------------------------------------------------------
# Compliance report export (Markdown, HTML, JSON, + optional PDF)
# ----------------------------------------------------------------------
def build_report_data(domain: str, email_domain: str) -> dict:
    domain = validate_domain(domain)
    email_domain = validate_domain(email_domain)
    now = datetime.datetime.now().isoformat(timespec="seconds")
    subdomain_result = get_subdomains(domain) if domain else {"subdomains": []}
    subs = subdomain_result.get("subdomains", [])
    dns = get_dns_info(domain) if domain else {}
    who = get_whois_info(domain) if domain else {}
    breach = get_breach_info(email_domain) if email_domain else {}
    email_sec = get_email_security(domain) if domain else {}
    tls = get_tls_cert_info(domain) if domain else {}

    previous = load_previous_run(domain) if domain else None
    diff = diff_subdomains(previous, subs) if domain else {}

    data = {
        "generated": now,
        "domain": domain,
        "email_domain": email_domain,
        "subdomains": subs,
        "dns": dns,
        "whois": who,
        "breach": breach,
        "email_security": email_sec,
        "tls": tls,
        "diff_since_last_run": diff,
    }
    if subdomain_result.get("error"):
        data["subdomains_error"] = subdomain_result["error"]
    if domain:
        save_run(domain, data)
    return data


def render_markdown(data: dict) -> str:
    subs = data["subdomains"]
    diff = data["diff_since_last_run"]
    lines = [
        "# Security & Compliance OSINT Report",
        f"Generated: {data['generated']}",
        f"Scope: {data['domain'] or 'n/a'} (email domain: {data['email_domain'] or 'n/a'})",
        "",
        "## 1. Subdomain Exposure (Certificate Transparency)",
        f"Found {len(subs)} publicly known hostnames:",
        "",
    ]
    lines += [f"- {s}" for s in subs[:200]] or ["- none found"]
    if data.get("subdomains_error"):
        lines += ["", f"*Note: {data['subdomains_error']}*"]
    new_subs = diff.get("new", []) if diff else []
    removed_subs = diff.get("removed", []) if diff else []
    if new_subs or removed_subs:
        lines += [
            "",
            "### Change since last run",
            f"- New: {', '.join(new_subs) if new_subs else 'none'}",
            f"- Removed: {', '.join(removed_subs) if removed_subs else 'none'}",
        ]
    if diff and diff.get("note"):
        lines += [f"- Note: {diff['note']}"]
    lines += [
        "",
        "## 2. DNS Exposure",
    ]
    if any(str(r).startswith("[error]") for r in data["dns"].get("A_records", [])):
        lines += [f'*Error resolving DNS: {data["dns"]["A_records"][0]}*']
    else:
        lines += [f"```\n{json.dumps(data['dns'], indent=2)}\n```"]
    lines += [
        "",
        "## 3. WHOIS Registration Exposure",
    ]
    if data["whois"].get("note"):
        lines += [f'*{data["whois"]["note"]}*']
    elif data["whois"].get("error"):
        lines += [f'*Error: {data["whois"]["error"]}*']
    else:
        lines += [f"```\n{json.dumps(data['whois'], indent=2)}\n```"]
    lines += [
        "",
        "## 4. Breach Exposure (HaveIBeenPwned)",
    ]
    if data["breach"].get("skipped"):
        lines += [f'*{data["breach"]["skipped"]}*']
    elif data["breach"].get("result"):
        lines += [f'*{data["breach"]["result"]}*']
    elif data["breach"].get("error"):
        lines += [f'*Error: {data["breach"]["error"]}*']
    else:
        lines += [f"```\n{json.dumps(data['breach'], indent=2)}\n```"]
    lines += [
        "",
        "## 5. Email Security Posture (SPF / DMARC / DKIM)",
    ]
    if data["email_security"].get("error"):
        lines += [f'*{data["email_security"]["error"]}*']
    else:
        lines += [f"```\n{json.dumps(data['email_security'], indent=2)}\n```"]
    lines += [
        "",
        "## 6. TLS Certificate",
    ]
    if data["tls"].get("error"):
        lines += [f'*{data["tls"]["error"]}*']
    else:
        lines += [f"```\n{json.dumps(data['tls'], indent=2)}\n```"]
    lines += [
        "",
        "## Notes",
        "- All data above comes from public, passive sources only.",
        "- No active scanning, credential testing, or third-party targeting was performed.",
        "- This tool should only be run against assets you are authorized to assess.",
    ]
    return "\n".join(lines)


def render_html(data: dict) -> str:
    subs = data["subdomains"]
    diff = data["diff_since_last_run"]
    new_subs = diff.get("new", []) if diff else []
    removed_subs = diff.get("removed", []) if diff else []

    def esc(text: str) -> str:
        return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    sections = [
        ("1. Subdomain Exposure (Certificate Transparency)", f"Found {len(subs)} publicly known hostnames",
         subs[:200] or ["none found"]),
        ("Change since last run", None, None),
        ("2. DNS Exposure", None, None),
        ("3. WHOIS Registration Exposure", None, None),
        ("4. Breach Exposure (HaveIBeenPwned)", None, None),
        ("5. Email Security Posture (SPF / DMARC / DKIM)", None, None),
        ("6. TLS Certificate", None, None),
    ]

    body_parts = []
    for i, (title, subtitle, items) in enumerate(sections):
        body_parts.append(f'<section class="section">')
        body_parts.append(f'<h2>{esc(title)}</h2>')
        if subtitle:
            body_parts.append(f'<p class="subtitle">{esc(subtitle)}</p>')
        if title.startswith("1."):
            if data.get("subdomains_error"):
                body_parts.append(f'<p class="error">{esc(data["subdomains_error"])}</p>')
            body_parts.append('<ul>' + ''.join(f'<li>{esc(s)}</li>' for s in items) + '</ul>')
        if title.startswith("Change"):
            if new_subs or removed_subs:
                body_parts.append('<div class="diff">')
                body_parts.append(f'<p><strong>New:</strong> {esc(", ".join(new_subs)) if new_subs else "none"}</p>')
                body_parts.append(f'<p><strong>Removed:</strong> {esc(", ".join(removed_subs)) if removed_subs else "none"}</p>')
                body_parts.append('</div>')
            if diff and diff.get("note"):
                body_parts.append(f'<p class="note">{esc(diff["note"])}</p>')
        if title.startswith("2."):
            if any(str(r).startswith("[error]") for r in data["dns"].get("A_records", [])):
                body_parts.append(f'<p class="error">{esc("Error resolving DNS: " + data["dns"]["A_records"][0])}</p>')
            else:
                body_parts.append(f'<pre>{esc(json.dumps(data["dns"], indent=2))}</pre>')
        if title.startswith("3."):
            if data["whois"].get("note"):
                body_parts.append(f'<p class="note">{esc(data["whois"]["note"])}</p>')
            elif data["whois"].get("error"):
                body_parts.append(f'<p class="error">{esc("Error: " + data["whois"]["error"])}</p>')
            else:
                body_parts.append(f'<pre>{esc(json.dumps(data["whois"], indent=2))}</pre>')
        if title.startswith("4."):
            if data["breach"].get("skipped"):
                body_parts.append(f'<p class="note">{esc(data["breach"]["skipped"])}</p>')
            elif data["breach"].get("result"):
                body_parts.append(f'<p class="note">{esc(data["breach"]["result"])}</p>')
            elif data["breach"].get("error"):
                body_parts.append(f'<p class="error">{esc("Error: " + data["breach"]["error"])}</p>')
            else:
                body_parts.append(f'<pre>{esc(json.dumps(data["breach"], indent=2))}</pre>')
        if title.startswith("5."):
            if data["email_security"].get("error"):
                body_parts.append(f'<p class="error">{esc("Error: " + data["email_security"]["error"])}</p>')
            else:
                body_parts.append(f'<pre>{esc(json.dumps(data["email_security"], indent=2))}</pre>')
        if title.startswith("6."):
            if data["tls"].get("error"):
                body_parts.append(f'<p class="error">{esc("Error: " + data["tls"]["error"])}</p>')
            else:
                body_parts.append(f'<pre>{esc(json.dumps(data["tls"], indent=2))}</pre>')
        body_parts.append('</section>')

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security &amp; Compliance OSINT Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 900px; margin: 40px auto; padding: 0 20px; background: #0f1115; color: #e6e6e6; line-height: 1.5; }}
  h1 {{ font-size: 1.6rem; margin-bottom: 0.25rem; }}
  .meta {{ color: #a0a0a0; margin-bottom: 1.5rem; }}
  .section {{ background: #1b1e24; padding: 18px; border-radius: 8px; margin-bottom: 16px; }}
  h2 {{ font-size: 1.15rem; margin-top: 0; color: #fff; }}
  .subtitle {{ color: #a0a0a0; margin-top: -0.5rem; }}
  ul {{ padding-left: 1.25rem; margin: 0.5rem 0 0 0; }}
  li {{ margin-bottom: 0.25rem; }}
  pre {{ background: #0f1115; padding: 14px; border-radius: 6px; overflow: auto; white-space: pre-wrap; font-size: 0.9rem; }}
  .diff {{ background: #252a33; padding: 12px; border-radius: 6px; margin-top: 0.5rem; }}
  .diff p {{ margin: 0.25rem 0; }}
  .error {{ color: #f0ad4e; }}
  .note {{ color: #999; font-size: 0.85rem; }}
  .footer {{ margin-top: 24px; padding-top: 12px; border-top: 1px solid #333; color: #777; font-size: 0.85rem; }}
</style>
</head>
<body>
<h1>Security &amp; Compliance OSINT Report</h1>
<p class="meta">Generated: {esc(data['generated'])} &nbsp;|&nbsp; Scope: {esc(data['domain'] or 'n/a')} (email domain: {esc(data['email_domain'] or 'n/a')})</p>
{"".join(body_parts)}
<p class="footer">All data above comes from public, passive sources only. No active scanning, credential testing, or third-party targeting was performed. This tool should only be run against assets you are authorized to assess.</p>
</body>
</html>"""


def render_pdf(data: dict, out_path: str):
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Preformatted
        from reportlab.lib.styles import getSampleStyleSheet
    except ImportError as e:
        raise ImportError("PDF export needs reportlab. Run: pip install reportlab --break-system-packages") from e

    doc = SimpleDocTemplate(out_path, pagesize=letter)
    styles = getSampleStyleSheet()
    story = [Paragraph("Security &amp; Compliance OSINT Report", styles["Title"]), Spacer(1, 12)]
    story.append(Paragraph(f"Generated: {data['generated']}", styles["Normal"]))
    story.append(Paragraph(f"Scope: {data['domain'] or 'n/a'} (email domain: {data['email_domain'] or 'n/a'})", styles["Normal"]))
    story.append(Spacer(1, 12))

    sections = [
        ("Subdomain Exposure", "\n".join(data["subdomains"][:200]) or "none found"),
        ("Change since last run", json.dumps(data["diff_since_last_run"], indent=2)),
        ("DNS Exposure", json.dumps(data["dns"], indent=2)),
        ("WHOIS Registration Exposure", json.dumps(data["whois"], indent=2)),
        ("Breach Exposure (HaveIBeenPwned)", json.dumps(data["breach"], indent=2)),
        ("Email Security Posture", json.dumps(data["email_security"], indent=2)),
        ("TLS Certificate", json.dumps(data["tls"], indent=2)),
    ]
    for title, content in sections:
        story.append(Paragraph(title, styles["Heading2"]))
        story.append(Preformatted(content, styles["Code"]))
        story.append(Spacer(1, 10))

    doc.build(story)


# ----------------------------------------------------------------------
# Local web dashboard
# ----------------------------------------------------------------------
DASHBOARD_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>OSINT Admin Dashboard</title>
<style>body{font-family:system-ui,sans-serif;max-width:820px;margin:40px auto;padding:0 20px;background:#0f1115;color:#e6e6e6}h1{font-size:1.4rem}label{display:block;margin-top:12px;font-size:.9rem;color:#a0a0a0}input{box-sizing:border-box;width:100%;padding:8px;margin-top:4px;background:#1b1e24;border:1px solid #333;color:#eee;border-radius:6px}button{margin-top:18px;padding:10px 18px;background:#4f7cff;color:white;border:none;border-radius:6px;cursor:pointer}pre{background:#1b1e24;padding:14px;border-radius:8px;overflow:auto;white-space:pre-wrap}.note{font-size:.8rem;color:#999;margin-top:20px;border-top:1px solid #333;padding-top:10px}</style></head><body>
<h1>OSINT Admin Dashboard — Security &amp; Compliance</h1><p style="color:#f0ad4e">Only run this against domains/assets you own or are authorized to assess.</p>
<label>Dashboard access token</label><input id="token" type="password" autocomplete="current-password">
<label>Domain (attack surface / DNS / WHOIS)</label><input id="domain" placeholder="example.com">
<label>Corporate email domain (breach check, optional — needs HIBP_API_KEY set on server)</label><input id="email_domain" placeholder="example.com">
<button onclick="run()">Run Scan</button><pre id="out">Results will appear here...</pre>
<div class="note">Data sources: crt.sh, public DNS, WHOIS, SPF/DMARC/DKIM, TLS, and optional HaveIBeenPwned. Scan history is retained locally for the configured retention period.</div>
<script>async function run(){const token=document.getElementById("token").value;const domain=document.getElementById("domain").value.trim();const email_domain=document.getElementById("email_domain").value.trim();const out=document.getElementById("out");out.textContent="Running...";try{const res=await fetch("/scan",{method:"POST",headers:{"Content-Type":"application/json","X-Dashboard-Token":token},body:JSON.stringify({domain,email_domain})});out.textContent=await res.text();}catch(error){out.textContent="Request failed. Check the local server and try again.";}}</script></body></html>"""


def make_handler(token: str):
    limiter = RateLimiter()
    class Handler(http.server.BaseHTTPRequestHandler):
        def _security_headers(self):
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
        def _respond(self, status: int, body: str, content_type: str = 'text/plain; charset=utf-8'):
            encoded = body.encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(encoded)))
            self._security_headers()
            self.end_headers()
            self.wfile.write(encoded)
        def _rate_limit_ok(self) -> bool:
            if limiter.allow(self.client_address[0]): return True
            audit_event('http_request', 'rate_limited', self.client_address[0], path=self.path.split('?', 1)[0])
            self._respond(429, 'Rate limit exceeded. Try again shortly.'); return False
        def do_GET(self):
            if not self._rate_limit_ok(): return
            if self.path != '/': self._respond(404, 'Not found.'); return
            audit_event('dashboard_view', 'success', self.client_address[0])
            self._respond(200, DASHBOARD_HTML, 'text/html; charset=utf-8')
        def do_POST(self):
            if not self._rate_limit_ok(): return
            if self.path != '/scan': self._respond(404, 'Not found.'); return
            supplied = self.headers.get('X-Dashboard-Token', '')
            if not hmac.compare_digest(supplied, token):
                audit_event('scan_request', 'unauthorized', self.client_address[0])
                self._respond(401, 'Missing or invalid dashboard token.'); return
            try: length = int(self.headers.get('Content-Length', '-1'))
            except ValueError: length = -1
            if length < 0: self._respond(411, 'A valid Content-Length header is required.'); return
            if length > MAX_REQUEST_BODY_BYTES:
                audit_event('scan_request', 'rejected_oversize', self.client_address[0], content_length=length)
                self._respond(413, 'Request body too large.'); return
            if self.headers.get_content_type() != 'application/json': self._respond(415, 'Content-Type must be application/json.'); return
            try:
                payload = json.loads(self.rfile.read(length).decode('utf-8'))
                if not isinstance(payload, dict): raise ValueError('JSON body must be an object.')
                domain, email_domain = payload.get('domain', ''), payload.get('email_domain', '')
                if not isinstance(domain, str) or not isinstance(email_domain, str): raise ValueError('Domain fields must be strings.')
                data = build_report_data(domain, email_domain)
                report = render_markdown(data)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                audit_event('scan_request', 'invalid_input', self.client_address[0])
                self._respond(400, str(exc)); return
            except Exception:
                audit_event('scan_request', 'error', self.client_address[0])
                self._respond(500, 'Scan failed. See server logs for details.'); return
            audit_event('scan_request', 'success', self.client_address[0], domain=validate_domain(domain) if domain else '')
            self._respond(200, report)
        def log_message(self, format, *args): return
    return Handler


def serve(port: int = 8787):
    class ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    token = os.environ.get(DASHBOARD_TOKEN_ENV) or secrets.token_urlsafe(16)
    with ReusableTCPServer((DASHBOARD_BIND_HOST, port), make_handler(token)) as httpd:
        print(f"OSINT admin dashboard running at http://127.0.0.1:{port}")
        print(f"Dashboard token (enter in the page; never put it in a URL): {token}")
        if not os.environ.get(DASHBOARD_TOKEN_ENV):
            print(f"(Tip: set {DASHBOARD_TOKEN_ENV} env var to use a fixed token instead of a random one each run.)")
        print("Press Ctrl+C to stop.")
        httpd.serve_forever()


# ----------------------------------------------------------------------
# CLI entry point
# ----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="OSINT Admin Tool — Security & Compliance (authorized-use only)")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run a one-off scan, print report to terminal, and write Markdown, JSON, and HTML reports")
    scan_p.add_argument("--domain", default="", help="Domain to assess (subdomains/DNS/WHOIS/email-sec/TLS)")
    scan_p.add_argument("--email-domain", default="", help="Corporate email domain for breach check")
    scan_p.add_argument("--out", default="report.md", help="Output Markdown file path (default: report.md)")
    scan_p.add_argument("--pdf", action="store_true", help="Also write a .pdf version (requires: pip install reportlab --break-system-packages)")

    serve_p = sub.add_parser("serve", help="Launch local web dashboard (token-protected)")
    serve_p.add_argument("--port", type=int, default=8787)

    cron_p = sub.add_parser("cron-hint", help="Print a ready-to-use cron line for recurring scans")
    cron_p.add_argument("--domain", required=True)
    cron_p.add_argument("--email-domain", default="")
    cron_p.add_argument("--schedule", default="0 6 * * 1", help="Cron schedule expression (default: Monday 6am)")

    args = parser.parse_args()

    if args.command == "scan":
        if not args.domain and not args.email_domain:
            print("Provide at least --domain or --email-domain", file=sys.stderr)
            sys.exit(1)
        out_dir = os.path.dirname(os.path.abspath(args.out))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        data = build_report_data(args.domain, args.email_domain)
        report = render_markdown(data)

        print(report)
        print()

        with open(args.out, "w") as f:
            f.write(report)
        print(f"Markdown report written to {args.out}")

        json_path = os.path.splitext(args.out)[0] + ".json"
        with open(json_path, "w") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"JSON data written to {json_path}")

        html_path = os.path.splitext(args.out)[0] + ".html"
        with open(html_path, "w") as f:
            f.write(render_html(data))
        print(f"HTML report written to {html_path}")

        if args.pdf:
            try:
                pdf_path = os.path.splitext(args.out)[0] + ".pdf"
                render_pdf(data, pdf_path)
                print(f"PDF written to {pdf_path}")
            except ImportError:
                print("PDF export needs reportlab. Run: pip install reportlab --break-system-packages", file=sys.stderr)

    elif args.command == "serve":
        serve(args.port)

    elif args.command == "cron-hint":
        try:
            domain = validate_domain(args.domain)
            email_domain = validate_domain(args.email_domain) if args.email_domain else domain
            schedule = validate_cron_schedule(args.schedule)
        except ValueError as exc:
            parser.error(str(exc))
        script_path = shlex.quote(os.path.abspath(__file__))
        out_dir = shlex.quote(os.path.abspath("."))
        # Date expansion is intentional; domain and email_domain are validated.
        output_path = "reports/" + domain + "-$(date +\\%Y\\%m\\%d).md"
        cmd = (schedule + " cd " + out_dir + " && python3 " + script_path + " scan "
               + "--domain " + shlex.quote(domain) + " --email-domain " + shlex.quote(email_domain) + " "
               + "--out " + output_path)
        print("Add this line via `crontab -e` for recurring scans:\n")
        print(cmd)
        print("\nEach run prints the report to terminal and writes Markdown, JSON, and HTML files. "
              "Scans are auto-diffed against the previous one for that domain (stored in ./osint_history/), "
              "so the report flags new/removed subdomains.")


if __name__ == "__main__":
    main()
