# Security & Compliance OSINT Report
Generated: 2026-08-31T17:13:01
Scope: example.com (email domain: n/a)

## 1. Subdomain Exposure (Certificate Transparency)
Found 0 publicly known hostnames:

- none found

*Note: could not query crt.sh: HTTP Error 502: Bad Gateway*

## 2. DNS Exposure
```
{
  "A_records": [
    "104.20.23.154",
    "172.66.147.243"
  ],
  "reverse_dns": "n/a"
}
```

## 3. WHOIS Registration Exposure
```
{
  "note": "python-whois not installed. Run: pip install python-whois --break-system-packages"
}
```

## 4. Breach Exposure (HaveIBeenPwned)
```
{}
```

## 5. Email Security Posture (SPF / DMARC / DKIM)
```
{
  "spf": "present",
  "dmarc": "present",
  "dkim_default_selector": "present"
}
```

## 6. TLS Certificate
```
{
  "issuer": {
    "countryName": "US",
    "organizationName": "SSL Corporation",
    "commonName": "Cloudflare TLS Issuing ECC CA 3"
  },
  "expires": "Oct 27 22:17:21 2026 GMT",
  "days_until_expiry": 57,
  "flag": "ok"
}
```

## Notes
- All data above comes from public, passive sources only.
- No active scanning, credential testing, or third-party targeting was performed.
- This tool should only be run against assets you are authorized to assess.