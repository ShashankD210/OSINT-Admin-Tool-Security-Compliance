# Security & Compliance OSINT Report
Generated: 2026-08-31T18:00:00
Scope: target.com (email domain: target.com)

## 1. Subdomain Exposure (Certificate Transparency)
Found 0 publicly known hostnames:

- none found

*Note: could not query crt.sh: The read operation timed out*

## 2. DNS Exposure
```
{
  "A_records": [
    "151.101.66.187",
    "151.101.194.187",
    "151.101.130.187",
    "151.101.2.187"
  ],
  "reverse_dns": "n/a"
}
```

## 3. WHOIS Registration Exposure
*python-whois not installed. Run: pip install python-whois --break-system-packages*

## 4. Breach Exposure (HaveIBeenPwned)
*No HIBP_API_KEY set. Get one at https://haveibeenpwned.com/API/Key and set it as an environment variable to enable this panel.*

## 5. Email Security Posture (SPF / DMARC / DKIM)
```
{
  "spf": "present",
  "dmarc": "present",
  "dkim_default_selector": "not found (may use a non-default selector)"
}
```

## 6. TLS Certificate
```
{
  "issuer": {
    "countryName": "BE",
    "organizationName": "GlobalSign nv-sa",
    "commonName": "GlobalSign Atlas R46 OV TLS CA 2026 Q3"
  },
  "expires": "Mar 11 12:56:33 2027 GMT",
  "days_until_expiry": 192,
  "flag": "ok"
}
```

## Notes
- All data above comes from public, passive sources only.
- No active scanning, credential testing, or third-party targeting was performed.
- This tool should only be run against assets you are authorized to assess.