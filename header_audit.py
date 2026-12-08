#!/usr/bin/env python3
"""
header_audit.py - Passive HTTP security-header and TLS certificate auditor.

WHAT IT DOES
  * Sends ONE ordinary HTTPS GET request per site and reads the response headers.
  * Opens ONE TLS connection per site to read the certificate (validity, issuer, expiry).
  * Scores the defensive configuration out of 100 and writes an educational report.

WHAT IT NEVER DOES
  No port scanning, fuzzing, injection probes, brute forcing or flooding.
  Targets are processed sequentially with a delay between them, capped at 25 per run,
  and private / loopback addresses are refused unless explicitly allowed.

Only audit sites you own or are authorised to assess.

Usage:
  python header_audit.py example.org python.org
  python header_audit.py --file domains.txt --format both
  python header_audit.py --demo            # offline: simulated headers, no network
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # only needed for live mode
    requests = None
try:
    from tabulate import tabulate
except ImportError:
    tabulate = None

USER_AGENT = "header-audit/1.0 (passive defensive audit; read-only)"
MAX_TARGETS = 25
DEFAULT_DELAY = 1.5  # seconds between sites

# --------------------------------------------------------------------------- #
# Data structures
# --------------------------------------------------------------------------- #


@dataclass
class Check:
    key: str
    title: str
    max_points: int
    points: int = 0
    value: str | None = None
    findings: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        ratio = self.points / self.max_points if self.max_points else 0
        return "PASS" if ratio >= 0.8 else "WARN" if ratio >= 0.4 else "FAIL"


@dataclass
class TLSInfo:
    verified: bool = False
    error: str | None = None
    issuer: str | None = None
    subject: str | None = None
    not_before: dt.datetime | None = None
    not_after: dt.datetime | None = None
    days_left: int | None = None
    protocol: str | None = None
    cipher: str | None = None
    san: list[str] = field(default_factory=list)


@dataclass
class SiteResult:
    host: str
    url: str | None = None
    status_code: int | None = None
    checks: list[Check] = field(default_factory=list)
    tls: TLSInfo | None = None
    notes: list[str] = field(default_factory=list)
    error: str | None = None
    simulated: bool = False

    @property
    def score(self) -> int | None:
        return sum(c.points for c in self.checks) if self.checks else None

    @property
    def grade(self) -> str:
        s = self.score
        if s is None:
            return "N/A"
        return "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 70 else "D" if s >= 60 else "F"

    @property
    def risk(self) -> str:
        return {"A": "Low", "B": "Moderate", "C": "Elevated", "D": "High", "F": "Very high"}.get(self.grade, "Unknown")


# --------------------------------------------------------------------------- #
# Network collection (read-only)
# --------------------------------------------------------------------------- #


def normalise_target(raw: str) -> tuple[str, int]:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if not parsed.hostname:
        raise ValueError(f"Cannot parse target: {raw!r}")
    return parsed.hostname.lower(), parsed.port or 443


def resolves_to_private(host: str) -> bool | None:
    """True if any address is private/loopback/reserved, None if DNS fails."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True
    return False


def _flatten_name(rdns) -> str:
    d = {k: v for part in (rdns or ()) for (k, v) in part}
    org, cn = d.get("organizationName"), d.get("commonName")
    return f"{org} ({cn})" if org and cn else org or cn or "unknown"


def _tls_context() -> ssl.SSLContext:
    """Trust the same CA bundle that `requests` uses (certifi), so the TLS check and the
    HTTP request agree. Falls back to the operating system's store if certifi is absent.
    (On some Windows machines the OS store lacks certain issuers, which caused false
    'unable to get local issuer certificate' failures.)"""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def inspect_tls(host: str, port: int = 443, timeout: float = 10.0) -> TLSInfo:
    """Handshake with full verification (chain + hostname) and read the certificate."""
    info = TLSInfo()
    ctx = _tls_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                info.protocol = tls.version()
                info.cipher = (tls.cipher() or ("unknown",))[0]
    except ssl.SSLCertVerificationError as exc:
        info.error = f"Certificate verification failed: {exc.verify_message}"
        return info
    except (ssl.SSLError, OSError) as exc:
        info.error = f"TLS connection failed: {exc}"
        return info

    info.verified = True
    info.issuer = _flatten_name(cert.get("issuer"))
    info.subject = _flatten_name(cert.get("subject"))
    info.san = [v for (k, v) in cert.get("subjectAltName", ()) if k == "DNS"]
    utc = dt.timezone.utc
    info.not_before = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), utc)
    info.not_after = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), utc)
    info.days_left = (info.not_after - dt.datetime.now(utc)).days
    return info


def fetch_headers(host: str, port: int, timeout: float):
    """One GET request (redirects followed, body never downloaded)."""
    if requests is None:
        raise RuntimeError("The 'requests' package is required: pip install requests")
    url = f"https://{host}" + ("" if port == 443 else f":{port}")
    resp = requests.get(
        url, timeout=timeout, allow_redirects=True, stream=True,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"},
    )
    try:
        return resp.url, resp.status_code, dict(resp.headers), len(resp.history)
    finally:
        resp.close()


# --------------------------------------------------------------------------- #
# Evaluation engine (pure functions - easy to test offline)
# --------------------------------------------------------------------------- #


def _get(headers: dict, name: str) -> str | None:
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return None


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks:
            out.setdefault(toks[0].lower(), [t.lower() for t in toks[1:]])
    return out


def check_csp(h: dict) -> Check:
    c = Check("csp", "Content-Security-Policy", 25)
    value, report_only = _get(h, "Content-Security-Policy"), _get(h, "Content-Security-Policy-Report-Only")
    if not value:
        if report_only:
            c.points, c.value = 3, f"(report-only) {report_only}"
            c.findings.append("Only a Report-Only policy exists: it logs violations but blocks nothing.")
        else:
            c.findings.append("No CSP header: the browser has no allow-list limiting where scripts and other resources load from, so any injected script (XSS) runs freely.")
        return c

    c.value = value
    d = parse_csp(value)
    c.points += 10  # a policy is present and enforced

    scripts = d.get("script-src", d.get("default-src"))
    if scripts is None:
        c.findings.append("Neither script-src nor default-src is set, so scripts are not restricted.")
    else:
        strict = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'" for t in scripts)
        if "'unsafe-inline'" in scripts and not strict:
            c.findings.append("script sources allow 'unsafe-inline', which largely cancels CSP's XSS protection. Use nonces or hashes instead.")
        else:
            c.points += 5
        if "'unsafe-eval'" in scripts:
            c.findings.append("script sources allow 'unsafe-eval' (eval(), new Function()), a common XSS escalation route.")
        else:
            c.points += 3
        weak = [t for t in scripts if t in ("*", "http:", "https:", "data:")]
        if weak:
            c.findings.append(f"script sources contain overly broad entries: {', '.join(weak)}. Name the exact origins you trust.")
        else:
            c.points += 3

    if d.get("object-src") == ["'none'"] or d.get("default-src") == ["'none'"]:
        c.points += 2
    else:
        c.findings.append("object-src is not 'none': legacy plugin content (Flash/Java applets) is not blocked.")
    if "frame-ancestors" in d:
        c.points += 1
    else:
        c.findings.append("No frame-ancestors directive (modern clickjacking control).")
    if "base-uri" in d:
        c.points += 1
    else:
        c.findings.append("No base-uri directive: an injected <base> tag could redirect relative URLs.")
    return c


def check_hsts(h: dict) -> Check:
    c = Check("hsts", "Strict-Transport-Security", 20)
    value = _get(h, "Strict-Transport-Security")
    if not value:
        c.findings.append("No HSTS header: browsers may still try plain HTTP first, leaving users open to SSL-stripping on hostile networks.")
        return c
    c.value = value
    c.points += 6
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    max_age = int(m.group(1)) if m else 0
    if max_age >= 15_552_000:  # 180 days
        c.points += 6
        if max_age >= 31_536_000:
            c.points += 2
        else:
            c.findings.append(f"max-age is {max_age // 86400} days; 1 year (31536000) is the recommended minimum.")
    elif max_age > 0:
        c.points += 2
        c.findings.append(f"max-age is only {max_age // 86400} days; raise it to at least 31536000 (1 year).")
    else:
        c.findings.append("max-age is missing or zero, so HSTS is effectively disabled.")
    directives = value.lower()
    if "includesubdomains" in directives:
        c.points += 3
    else:
        c.findings.append("includeSubDomains is missing: subdomains are not covered.")
    if "preload" in directives:
        c.points += 3
    else:
        c.findings.append("'preload' is absent (optional): the site is not eligible for browser preload lists.")
    return c


def check_xfo(h: dict) -> Check:
    c = Check("xfo", "X-Frame-Options", 10)
    value = _get(h, "X-Frame-Options")
    csp = _get(h, "Content-Security-Policy")
    has_fa = bool(csp and "frame-ancestors" in parse_csp(csp))
    if value:
        c.value = value
        v = value.strip().upper()
        if v in ("DENY", "SAMEORIGIN"):
            c.points = 10
        elif v.startswith("ALLOW-FROM"):
            c.points = 3
            c.findings.append("ALLOW-FROM is obsolete and ignored by modern browsers. Use CSP frame-ancestors.")
        else:
            c.findings.append(f"Unrecognised value {value!r}. Valid values are DENY or SAMEORIGIN.")
    elif has_fa:
        c.points = 10
        c.value = "(absent, but CSP frame-ancestors is enforced)"
        c.findings.append("Header absent, yet clickjacking is covered by CSP frame-ancestors. Adding X-Frame-Options helps very old browsers.")
    else:
        c.findings.append("Not set: other sites can embed your pages in invisible iframes and trick users into clicking (clickjacking).")
    return c


def check_xcto(h: dict) -> Check:
    c = Check("xcto", "X-Content-Type-Options", 10)
    value = _get(h, "X-Content-Type-Options")
    if value and value.strip().lower() == "nosniff":
        c.points, c.value = 10, value
    elif value:
        c.value = value
        c.findings.append(f"Value {value!r} is invalid; the only defined value is 'nosniff'.")
    else:
        c.findings.append("Not set: browsers may MIME-sniff responses and execute, for example, an uploaded text file as a script.")
    return c


def check_referrer(h: dict) -> Check:
    c = Check("referrer", "Referrer-Policy", 5)
    value = _get(h, "Referrer-Policy")
    if not value:
        c.findings.append("Not set: full URLs (possibly containing tokens or IDs) may leak to third parties through the Referer header.")
        return c
    c.value = value
    effective = value.split(",")[-1].strip().lower()  # last recognised token wins
    good = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
    if effective in good:
        c.points = 5
    elif effective == "unsafe-url":
        c.findings.append("'unsafe-url' sends the full URL everywhere, including over HTTP.")
    else:
        c.points = 2
        c.findings.append(f"'{effective}' is weaker than recommended; prefer strict-origin-when-cross-origin or stricter.")
    return c


def check_permissions(h: dict) -> Check:
    c = Check("permissions", "Permissions-Policy", 5)
    value = _get(h, "Permissions-Policy")
    legacy = _get(h, "Feature-Policy")
    if value:
        c.points, c.value = 5, value
    elif legacy:
        c.points, c.value = 2, f"(legacy Feature-Policy) {legacy}"
        c.findings.append("Feature-Policy is deprecated; migrate to Permissions-Policy.")
    else:
        c.findings.append("Not set: powerful browser features (camera, microphone, geolocation) are not explicitly restricted for your pages and embeds.")
    return c


def check_tls(tls: TLSInfo) -> Check:
    c = Check("tls", "TLS certificate", 25)
    if not tls.verified:
        c.value = "not verified"
        c.findings.append(tls.error or "Certificate could not be verified.")
        return c
    c.value = f"{tls.protocol}, expires {tls.not_after:%Y-%m-%d} ({tls.days_left} days)"
    c.points += 15  # trusted chain + hostname match + currently valid
    if tls.days_left is not None:
        if tls.days_left >= 30:
            c.points += 5
        elif tls.days_left >= 14:
            c.points += 3
            c.findings.append(f"Certificate expires in {tls.days_left} days. Renew soon and check that auto-renewal works.")
        else:
            c.points += 1
            c.findings.append(f"Certificate expires in only {tls.days_left} days: renew immediately.")
    if tls.protocol == "TLSv1.3":
        c.points += 5
    elif tls.protocol == "TLSv1.2":
        c.points += 4
        c.findings.append("TLS 1.3 was not negotiated. Enable it on the server if supported.")
    else:
        c.findings.append(f"Negotiated protocol {tls.protocol} is outdated. Allow only TLS 1.2 and 1.3.")
    return c


def evaluate_site(host, url, status, headers, tls, notes=None, simulated=False) -> SiteResult:
    r = SiteResult(host=host, url=url, status_code=status, tls=tls, notes=list(notes or []), simulated=simulated)
    r.checks = [check_csp(headers), check_hsts(headers), check_xfo(headers), check_xcto(headers),
                check_referrer(headers), check_permissions(headers), check_tls(tls)]
    server, powered = _get(headers, "Server"), _get(headers, "X-Powered-By")
    if server and re.search(r"\d", server):
        r.notes.append(f"`Server: {server}` reveals a software version. Consider hiding it (server_tokens off / ServerTokens Prod).")
    if powered:
        r.notes.append(f"`X-Powered-By: {powered}` reveals the application stack. Remove it.")
    return r


# --------------------------------------------------------------------------- #
# Remediation knowledge base
# --------------------------------------------------------------------------- #

CSP_EX = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
HSTS_EX = "max-age=31536000; includeSubDomains; preload"
PERM_EX = "camera=(), microphone=(), geolocation=()"

REMEDIATION = {
    "csp": ("A CSP tells the browser which origins may supply scripts, styles, images and frames. Even if an attacker injects markup, the browser refuses to run code from disallowed places.",
            "Content-Security-Policy", CSP_EX, "Start with Content-Security-Policy-Report-Only to find breakage, then enforce."),
    "hsts": ("HSTS makes browsers talk to your site over HTTPS only, defeating SSL-stripping and downgrade attacks.",
             "Strict-Transport-Security", HSTS_EX, "Only add 'preload' once every subdomain supports HTTPS: preloading is hard to undo."),
    "xfo": ("Stops your pages being framed by other sites, which is the mechanism behind clickjacking.",
            "X-Frame-Options", "DENY", "Use SAMEORIGIN if you frame your own pages. Prefer CSP frame-ancestors as the modern control."),
    "xcto": ("Forces the browser to respect the declared Content-Type instead of guessing, which blocks MIME-confusion attacks.",
             "X-Content-Type-Options", "nosniff", "Make sure every response carries a correct Content-Type."),
    "referrer": ("Controls how much of the current URL is shared with other sites when users click links or load resources.",
                 "Referrer-Policy", "strict-origin-when-cross-origin", "Use no-referrer for highly sensitive apps."),
    "permissions": ("Lets you switch off browser features (camera, microphone, geolocation, ...) your site does not need.",
                    "Permissions-Policy", PERM_EX, "List only the features you really use inside the parentheses."),
}


def server_snippets(header: str, value: str) -> str:
    return (f"nginx   : add_header {header} \"{value}\" always;\n"
            f"Apache  : Header always set {header} \"{value}\"\n"
            f"Express : res.setHeader('{header}', \"{value}\")  // or use the helmet package")


# --------------------------------------------------------------------------- #
# Report generation
# --------------------------------------------------------------------------- #


def table(rows, headers) -> str:
    if tabulate:
        return tabulate(rows, headers=headers, tablefmt="github")
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def _clip(s: str | None, n: int = 70) -> str:
    if not s:
        return "— missing —"
    s = s.replace("|", "\\|")
    return s if len(s) <= n else s[: n - 1] + "…"


def explain_score(r: SiteResult) -> str:
    lost = sorted((c for c in r.checks if c.points < c.max_points), key=lambda c: c.max_points - c.points, reverse=True)
    text = {"A": "Strong configuration. Remaining items are polish.",
            "B": "Good baseline with some gaps worth closing.",
            "C": "Partial protection. Several important defences are missing or weak.",
            "D": "Weak posture. Common web attacks are not mitigated by the browser.",
            "F": "Poor posture. Most defensive layers are absent."}.get(r.grade, "")
    out = f"**Score: {r.score}/100 - Grade {r.grade} - Risk: {r.risk}.** {text}\n\n"
    if lost:
        out += "Points lost, largest first: " + "; ".join(f"{c.title} (-{c.max_points - c.points})" for c in lost[:4]) + "."
    return out


def render_site(r: SiteResult) -> str:
    md = [f"## {r.host}", ""]
    if r.simulated:
        md += ["> **SIMULATED DATA** - headers below are illustrative fixtures, not a real scan.", ""]
    if r.error:
        md += [f"**Audit could not be completed:** {r.error}", ""]
        return "\n".join(md)
    md += [f"- Final URL: `{r.url}` (HTTP {r.status_code})", "", explain_score(r), ""]

    t = r.tls
    md += ["### TLS certificate", ""]
    if t and t.verified:
        md += [table([["Verification", "Trusted chain, hostname matches"], ["Issuer", t.issuer], ["Subject", t.subject],
                      ["Valid from", f"{t.not_before:%Y-%m-%d}"], ["Expires", f"{t.not_after:%Y-%m-%d} ({t.days_left} days left)"],
                      ["Protocol / cipher", f"{t.protocol} / {t.cipher}"]], ["Property", "Value"]), ""]
    else:
        md += [f"**Not verified.** {t.error if t else 'No TLS data.'}", ""]

    md += ["### Header results", ""]
    rows = [[c.title, c.status, f"{c.points}/{c.max_points}", _clip(c.value)] for c in r.checks if c.key != "tls"]
    md += [table(rows, ["Header", "Status", "Points", "Observed value"]), ""]

    md += ["### Findings", ""]
    for c in r.checks:
        for f in c.findings:
            md.append(f"- **{c.title}**: {f}")
    md.append("")

    todo = [c for c in r.checks if c.points < c.max_points and c.key in REMEDIATION]
    md += ["### Remediation guide", ""]
    if not todo:
        md += ["No header changes needed.", ""]
    for c in todo:
        why, header, value, tip = REMEDIATION[c.key]
        md += [f"#### {c.title}", f"*Why it matters:* {why}", "", f"*Recommended:* `{header}: {value}`", "",
               "```", server_snippets(header, value), "```", f"*Tip:* {tip}", ""]
    tls_c = next(c for c in r.checks if c.key == "tls")
    if tls_c.points < tls_c.max_points:
        md += ["#### TLS certificate", "Use automated renewal (ACME / Let's Encrypt with certbot, or your cloud provider's managed certificates), "
               "serve the full certificate chain, and allow only TLS 1.2 and 1.3.", ""]
    if r.notes:
        md += ["### Information-disclosure notes", ""] + [f"- {n}" for n in r.notes] + [""]
    return "\n".join(md)


def render_report(results: list[SiteResult], generated: dt.datetime) -> str:
    md = ["# HTTP Security Header Audit Report", "",
          f"Generated: {generated:%Y-%m-%d %H:%M UTC}  ",
          "Method: passive and read-only (one HTTPS GET and one TLS handshake per site). No attack traffic was sent.", ""]
    if any(r.simulated for r in results):
        md += ["> **Demo mode:** results use simulated header sets to demonstrate the scoring engine. Run without `--demo` for live audits.", ""]
    md += ["## Summary", ""]
    rows = [[r.host, "-" if r.score is None else f"{r.score}/100", r.grade, r.risk if r.score is not None else "Error (see details below)"]
            for r in sorted(results, key=lambda x: -(x.score if x.score is not None else -1))]
    md += [table(rows, ["Site", "Score", "Grade", "Risk"]), "",
           "### How the score works", "",
           table([["Content-Security-Policy", 25, "present, no unsafe-inline/eval, no wildcards, object-src, frame-ancestors, base-uri"],
                  ["Strict-Transport-Security", 20, "present, max-age >= 1 year, includeSubDomains, preload"],
                  ["X-Frame-Options", 10, "DENY / SAMEORIGIN (or CSP frame-ancestors)"],
                  ["X-Content-Type-Options", 10, "nosniff"],
                  ["Referrer-Policy", 5, "strict-origin-when-cross-origin or stricter"],
                  ["Permissions-Policy", 5, "present"],
                  ["TLS certificate", 25, "trusted + hostname match (15), time left (5), TLS 1.3 (5) / 1.2 (4)"]],
                 ["Category", "Max", "Earned by"]),
           "", "Grades: A 90+, B 80+, C 70+, D 60+, F below 60.", ""]
    for r in results:
        md += ["---", "", render_site(r)]
    return "\n".join(md)


def to_text(md: str) -> str:
    txt = re.sub(r"^#{1,6}\s*", "", md, flags=re.M)
    txt = re.sub(r"^```\s*$\n?", "", txt, flags=re.M)
    txt = txt.replace("**", "").replace("`", "").replace("> ", "")
    txt = re.sub(r"(?<![\w*])\*(?=\S)([^*\n]+?)\*(?![\w*])", r"\1", txt)
    return txt


# --------------------------------------------------------------------------- #
# Demo fixtures (SIMULATED - for offline testing of the scoring engine)
# --------------------------------------------------------------------------- #


def demo_results() -> list[SiteResult]:
    utc = dt.timezone.utc
    now = dt.datetime.now(utc)

    def tls(days, proto, issuer, host):
        return TLSInfo(True, None, issuer, host, now - dt.timedelta(days=90 - days), now + dt.timedelta(days=days), days, proto,
                       "TLS_AES_256_GCM_SHA384", [host])

    fixtures = [
        ("strong.demo.example", tls(60, "TLSv1.3", "Let's Encrypt (E5)", "strong.demo.example"), {
            "Content-Security-Policy": "default-src 'none'; script-src 'self' 'nonce-r4nd0m'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
            "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Server": "cloudflare"}),
        ("mixed.demo.example", tls(20, "TLSv1.2", "DigiCert Inc (DigiCert TLS RSA SHA256 2020 CA1)", "mixed.demo.example"), {
            "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.example.net",
            "Strict-Transport-Security": "max-age=15552000; includeSubDomains",
            "X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer-when-downgrade",
            "Server": "nginx/1.18.0"}),
        ("weak.demo.example", tls(9, "TLSv1.2", "Sectigo Limited (Sectigo RSA DV CA)", "weak.demo.example"), {
            "Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3"}),
    ]
    return [evaluate_site(h, f"https://{h}/", 200, hdrs, t, simulated=True) for h, t, hdrs in fixtures]


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def audit_live(raw: str, args) -> SiteResult:
    try:
        host, port = normalise_target(raw)
    except ValueError as exc:
        return SiteResult(host=raw, error=str(exc))
    priv = resolves_to_private(host)
    if priv is None:
        return SiteResult(host=host, error="DNS resolution failed.")
    if priv and not args.allow_private:
        return SiteResult(host=host, error="Resolves to a private/loopback address. Skipped (use --allow-private only for systems you own).")
    tls = inspect_tls(host, port, args.timeout)
    try:
        url, status, headers, hops = fetch_headers(host, port, args.timeout)
    except Exception as exc:  # requests exceptions, SSL errors, etc.
        return SiteResult(host=host, tls=tls, error=f"HTTP request failed: {type(exc).__name__}: {exc}")
    notes = [f"Request followed {hops} redirect(s)."] if hops else []
    return evaluate_site(host, url, status, headers, tls, notes)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Passive HTTP security-header and TLS auditor (defensive, read-only).")
    p.add_argument("targets", nargs="*", help="domains or URLs to audit")
    p.add_argument("-f", "--file", help="text file with one domain per line")
    p.add_argument("-o", "--output-dir", default="reports")
    p.add_argument("--format", choices=["md", "txt", "both"], default="md")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="seconds to wait between sites")
    p.add_argument("--allow-private", action="store_true", help="permit private/loopback targets (your own systems only)")
    p.add_argument("--demo", action="store_true", help="offline mode: score built-in SIMULATED fixtures")
    args = p.parse_args(argv)

    if args.demo:
        results = demo_results()
    else:
        targets = list(args.targets)
        if args.file:
            targets += [l.strip() for l in Path(args.file).read_text().splitlines() if l.strip() and not l.startswith("#")]
        targets = list(dict.fromkeys(targets))
        if not targets:
            p.error("give at least one target, --file, or --demo")
        if len(targets) > MAX_TARGETS:
            print(f"Limiting to the first {MAX_TARGETS} targets.", file=sys.stderr)
            targets = targets[:MAX_TARGETS]
        print("Passive audit only: one GET + one TLS handshake per site. Only audit sites you are authorised to assess.\n")
        results = []
        for i, t in enumerate(targets):
            print(f"[{i + 1}/{len(targets)}] {t} ...", flush=True)
            results.append(audit_live(t, args))
            if i < len(targets) - 1:
                time.sleep(args.delay)

    now = dt.datetime.now(dt.timezone.utc)
    report = render_report(results, now)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"audit_{'demo_' if args.demo else ''}{now:%Y%m%d_%H%M%S}"
    written = []
    if args.format in ("md", "both"):
        (out / f"{stem}.md").write_text(report, encoding="utf-8")
        written.append(out / f"{stem}.md")
    if args.format in ("txt", "both"):
        (out / f"{stem}.txt").write_text(to_text(report), encoding="utf-8")
        written.append(out / f"{stem}.txt")

    print()
    print(table([[r.host, "-" if r.score is None else r.score, r.grade, r.risk if r.score is not None else "error"] for r in results],
                ["Site", "Score", "Grade", "Risk"]))
    for w in written:
        print(f"\nReport written: {w}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
 
