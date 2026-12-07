# HTTP Security Header Auditor

A small, **passive and read-only** Python tool that inspects the HTTP response headers and TLS certificate of a website, scores its defensive posture out of 100, and writes an educational remediation report for developers.

## Ethical scope

| The tool does | The tool never does |
|---|---|
| One ordinary HTTPS `GET` per site (body is not downloaded) | Port scanning, fuzzing, or injection probes |
| One TLS handshake per site to read the certificate | Brute forcing, crawling, or flooding |
| Waits between sites (`--delay`, default 1.5 s), max 25 targets per run | Hitting private/loopback addresses (skipped unless `--allow-private`) |

Only audit websites you own or have written permission to assess.

## Install and run

```bash
pip install requests tabulate        # tabulate is optional (fallback table builder included)

python header_audit.py example.org python.org          # audit specific sites
python header_audit.py --file domains.txt --format both # md + txt reports
python header_audit.py --demo                           # offline demo, simulated data
```

Options: `-o/--output-dir`, `--format md|txt|both`, `--timeout`, `--delay`, `--allow-private`, `--demo`.

Reports are written to `reports/`. Reports named `audit_demo_*` use **simulated** headers to demonstrate the scoring engine. Run without `--demo` for real results.

## Scoring model (100 points)

| Category | Max | How points are earned |
|---|---|---|
| Content-Security-Policy | 25 | enforced policy (10); no `'unsafe-inline'` without nonce/hash (5); no `'unsafe-eval'` (3); no `*`/`http:`/`https:`/`data:` in script sources (3); `object-src 'none'` (2); `frame-ancestors` (1); `base-uri` (1) |
| Strict-Transport-Security | 20 | present (6); `max-age` ≥ 180 days (6) and ≥ 1 year (+2); `includeSubDomains` (3); `preload` (3) |
| X-Frame-Options | 10 | `DENY` or `SAMEORIGIN` (10); also accepted if CSP `frame-ancestors` is enforced; `ALLOW-FROM` (3, obsolete) |
| X-Content-Type-Options | 10 | `nosniff` |
| Referrer-Policy | 5 | `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin` (5); weaker values (2) |
| Permissions-Policy | 5 | present (5); legacy `Feature-Policy` (2) |
| TLS certificate | 25 | trusted chain + hostname match + currently valid (15); ≥ 30 days left (5, fewer days earn less); TLS 1.3 (5) or TLS 1.2 (4) |

**Grades:** A 90+, B 80+, C 70+, D 60+, F below 60. Risk labels: Low, Moderate, Elevated, High, Very high.

The weights reflect how much each control reduces common web risk: CSP and TLS carry the most weight because they defend against script injection and traffic interception. Headers follow the [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/) recommendations.

## What each header defends against

### Content-Security-Policy (CSP)
**Threat:** Cross-site scripting (XSS) and data injection.
**How it helps:** The server tells the browser which origins may provide scripts, styles, images, frames and more. If an attacker manages to inject a `<script>` tag, the browser refuses to run it unless it matches the policy.
**Recommended starting point:**
`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`
**Pitfalls:** `'unsafe-inline'` and `'unsafe-eval'` weaken it a lot. Use nonces or hashes. Roll out with `Content-Security-Policy-Report-Only` first.

### Strict-Transport-Security (HSTS)
**Threat:** SSL stripping and protocol-downgrade attacks, especially on public Wi-Fi.
**How it helps:** After the first HTTPS visit, the browser refuses to use plain HTTP for your domain for `max-age` seconds.
**Recommended:** `max-age=31536000; includeSubDomains; preload`
**Pitfalls:** Make sure all subdomains support HTTPS before adding `includeSubDomains` or `preload`. Preloading is difficult to reverse.

### X-Frame-Options
**Threat:** Clickjacking, where your page is loaded in a hidden iframe and users are tricked into clicking buttons.
**How it helps:** `DENY` forbids framing entirely; `SAMEORIGIN` allows only your own site to frame the page.
**Note:** CSP `frame-ancestors` is the modern replacement. Sending both gives the widest browser coverage.

### X-Content-Type-Options
**Threat:** MIME sniffing, where a browser guesses a file's type and may execute, for example, an uploaded file as JavaScript.
**How it helps:** `nosniff` makes the browser trust the declared `Content-Type`.
**Recommended:** `nosniff`

### Referrer-Policy
**Threat:** Leakage of sensitive URLs (session tokens, IDs, internal paths) to third-party sites through the `Referer` header.
**Recommended:** `strict-origin-when-cross-origin` (or `no-referrer` for sensitive apps).

### Permissions-Policy
**Threat:** Abuse of powerful browser features (camera, microphone, geolocation) by your own pages, compromised scripts, or embedded third-party frames.
**Recommended:** `camera=(), microphone=(), geolocation=()`, listing only what your site needs.

### TLS certificate
**Threat:** Eavesdropping and impersonation.
**What is checked:** trusted chain and hostname match (validated with Python's default `ssl` context), issuer, validity window, days until expiry, and negotiated protocol version. Expired or untrusted certificates cause the handshake to fail, and the report records the exact reason.

## Information-disclosure notes
The report also flags `Server` headers that reveal version numbers and `X-Powered-By` headers. These are not scored, but they help attackers choose known exploits.

## Project layout
```
header_audit.py   the auditor (collection, scoring engine, report writer)
domains.txt       example target list
reports/          generated .md / .txt reports
```

## Limitations
- A header check shows what the server sent for one URL (the final URL after redirects). Other paths may differ.
- CSP analysis covers the most common weaknesses but is not a full CSP evaluator.
- Presence and strength of headers is one layer of security, not a full assessment.
