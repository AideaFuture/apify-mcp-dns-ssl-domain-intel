# MCP DNS, Email Security (SPF/DMARC/BIMI/CAA), TLS & security.txt Intel

**Zero-browser, zero-dependency Apify Actor & MCP tool** for AI agents, B2B sales/security vetting, vendor due diligence, email deliverability diagnostics, and SaaS onboarding checks.

Inspect any public domain using pure HTTP **DNS-over-HTTPS** (`cloudflare-dns.com` with `dns.google` fallback), native Node.js **`node:tls`** certificate inspection on SSRF-validated public IPs, and **RFC 9116 `/.well-known/security.txt`** parsing—returning a compact (`< 2.5 KB`) agent-ready JSON digest.

## Why Zero-Browser?
- **Sub-second, near-zero compute**: Pure Node.js 20+ ESM (`node:22-alpine`), zero external npm dependencies, no Chromium.
- **Strict SSRF & DNS-rebinding protection**: Blocks `localhost`, `.local`/`.internal`, RFC1918/RFC4193/RFC6598/link-local metadata IPs, and raw IP literals, then pins outbound TLS sockets to the validated public IP with SNI `servername`.
- **Honest Pay-Per-Event billing**: `$0.001` run start + `$0.01` per completed `ok` domain audit. Blocked, invalid, or failed lookups are never charged.

## Core Capabilities
1. **DoH Multi-Record DNS Intelligence**:
   - Queries `A`, `AAAA`, `MX`, `TXT`, `NS`, `CAA`, `_dmarc.<domain>`, `_mta-sts.<domain>`, and `default._bimi.<domain>`.
   - Automatic Cloudflare DoH primary + Google DNS fallback and multi-segment TXT unquoting.
2. **Cloud, DNS, CDN & Email Provider Fingerprinting**:
   - Detects Cloudflare, AWS Route 53 / CloudFront, Google Cloud DNS, Azure DNS, Vercel, Netlify, Fastly, GitHub Pages, Google Workspace, Microsoft 365, Proton Mail, Fastmail, Zoho Mail, Amazon SES, SendGrid, Mailgun, Postmark, Resend, Mimecast, Proofpoint, and more.
3. **RFC 7208 / 7489 Email Security Score (0–100)**:
   - Deep **SPF** analysis: `-all`/`~all`/`?all`/`+all`, duplicate `v=spf1` permerror, deprecated `ptr`, and exact **10 DNS lookup limit** counting.
   - Deep **DMARC** analysis: `p=reject`/`quarantine`/`none`, `sp=`, `pct=`, `rua=`/`ruf=`, alignment tags, duplicate detection.
   - Checks **MTA-STS** (`v=STSv1`), **BIMI** (`v=BIMI1`), and **CAA** certificate authority pinning.
4. **Native `node:tls` & RFC 9116 `security.txt`**:
   - Certificate validity, chain trust, wildcard/exact SAN matching, issuer, protocol (`TLSv1.3`/`TLSv1.2`/deprecated `TLSv1.0–1.1`), cipher, and expiry warnings (`<30d`, `<14d`, expired).
   - Fetches and parses `/.well-known/security.txt` (`Contact`, `Expires`, `Policy`, `Encryption`, expiry flag).

## Input Example
```json
{
  "domains": ["github.com", "https://cloudflare.com/pricing"],
  "checkTls": true,
  "checkSecurityTxt": true,
  "concurrency": 5,
  "timeoutMs": 6000,
  "includeMarkdownSummary": true
}
```

## Output Digest Example
```json
{
  "domain": "github.com",
  "status": "ok",
  "domainHealthScore": 96,
  "grade": "A",
  "riskLevel": "low",
  "emailSecurityScore": 92,
  "emailGrade": "A",
  "providers": {
    "dns": ["AWS Route 53"],
    "email": ["Google Workspace"],
    "hostingCdn": ["GitHub Pages"]
  },
  "tls": {
    "reachable": true,
    "valid": true,
    "hostnameMatch": true,
    "issuer": "Sectigo Limited",
    "daysUntilExpiry": 120,
    "protocol": "TLSv1.3"
  },
  "securityTxt": {
    "found": true,
    "valid": true,
    "expired": false,
    "contacts": ["https://bounty.github.com"]
  },
  "issues": [],
  "recommendations": [],
  "tokenOptimizedMarkdown": "**github.com** | Score: **96/100 (A)** | Email: **92/100 (A)** | Risk: **low** | DNS: AWS Route 53 | Mail: Google Workspace | TLS: TLSv1.3 (120d, valid=true) | Issues: none"
}
```

## Local CLI & Testing
```bash
npm run check
npm test
npm run local
```

## MCP Tool Manifest
See [`mcp-manifest.json`](./mcp-manifest.json) for the `audit_domain_intel` tool schema and Pay-Per-Event pricing.

## License
MIT — Copyright (c) 2026 AideaFuture
