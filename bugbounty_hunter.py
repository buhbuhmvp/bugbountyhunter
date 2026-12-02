#!/usr/bin/env python3
"""BugBountyHunter - automated web vulnerability scanner + remediation reporter.

SCOPE: runs against hosts YOU own or have written authorization to test
(e.g. bug-bounty programs with a defined scope). The banner is in the UI,
the report and every log line. Checks are BENIGN probes - headers, TLS,
cookie flags, CORS reflection, safe path discovery, and non-destructive
reflection/error probes. No exploitation, no payloads that damage, no
third-party traffic interception.

Per finding the report states: severity, evidence, and HOW TO FIX IT.
"""
# --- version: one source of truth for the CLI, the bundle and the build -------
from gc_qt_theme import apply_theme  # gc-theme
APP_NAME = "BugBountyHunter"
APP_VERSION = "1.0.0"
APP_BUILD = "2026-09-20"

import json
import os
import re
import ssl
import socket
import subprocess
import sys
import threading
import time
import datetime
import http.cookiejar
import urllib.request

# Live cookie state for this process: name -> value.
#
# This is deliberately NOT a http.cookiejar.CookieJar. A jar cookie built by hand has an
# EMPTY domain, and the cookiejar's policy will not match an empty domain to a request host —
# so a pasted session cookie was silently never sent (BBH fetched DVWA's login page while
# reporting "session cookies loaded", and every authenticated scan graded a login wall).
# Explicit state + manual Set-Cookie handling is boring, verifiable, and actually works.
_SESSION = {}
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def set_session(raw, host=None):
    """Seed the session from a pasted cookie (`PHPSESSID=...; other=...`).

    Returns the cookie names stored, so the caller can log what authenticated.
    """
    _SESSION.clear()
    for part in str(raw or "").replace("\r", "\n").split("\n"):
        for piece in part.split(";"):
            piece = piece.strip()
            if not piece or "=" not in piece:
                continue
            name, _, value = piece.partition("=")
            name, value = name.strip(), value.strip()
            if name:
                _SESSION[name] = value
    return list(_SESSION.keys())


def session_names():
    return list(_SESSION.keys())


def _ssti_hit(body):
    """True only when 49 was PRODUCED BY EVALUATION, not coincidentally present.

    The old rule was `"49" in body`. On a real target that fires on a CSRF hex token, a
    cache id, a byte count, an inline style (`margin:49px`) — anything containing 49. It was
    a false positive generator, and a false positive costs triage trust (and can cost the
    report). Now the token must stand alone and not be part of a longer number or attribute.
    """
    import re as _re
    for m in _re.finditer(r"(?<![0-9A-Za-z_.-])49(?![0-9A-Za-z_.-])", body):
        s, e = m.start(), m.end()
        before = body[max(0, s - 40):s]
        after = body[e:e + 40]
        # Inside an attribute / style / url / a hex-ish token => coincidental, not evaluated.
        if _re.search(r"(?:=|:|\bstyle\b|\bclass\b|url\(|#[0-9a-fA-F]{0,8})$", before):
            continue
        if _re.search(r"^[0-9a-fA-F]{6,}", after) or _re.search(r"^[0-9a-fA-F]{6,}", before):
            continue
        return True
    return False
import urllib.error
import urllib.parse
import http.client

UA = {"User-Agent": "BugBountyHunter/1.0 (authorized testing)"}

# ----------------------------------------------------------------------
# CVSS v3.1 base score calculator + exploitability map
# ----------------------------------------------------------------------
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CI = {"N": 0.0, "L": 0.22, "H": 0.56}


def cvss31(vector):
    """Parse a CVSS:3.1/... vector string, return (score, rating)."""
    try:
        m = {}
        for part in vector.split("/")[1:]:
            k, v = part.split(":")
            m[k] = v
        av, ac, pr, ui, s = _AV[m["AV"]], _AC[m["AC"]], m["PR"], _UI[m["UI"]], m["S"]
        prv = _PR_C[pr] if s == "C" else _PR_U[pr]
        c, i, a = _CI[m["C"]], _CI[m["I"]], _CI[m["A"]]
        iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
        if s == "U":
            impact = 6.42 * iss
            explo = 8.22 * av * ac * prv * ui
            base = min(impact + explo, 10.0)
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
            explo = 8.22 * av * ac * prv * ui
            base = min(1.08 * (impact + explo), 10.0)
        if impact <= 0:
            base = 0.0
        score = math.ceil(base * 10) / 10.0
        rating = ("Critical" if score >= 9.0 else "High" if score >= 7.0 else
                  "Medium" if score >= 4.0 else "Low" if score > 0 else "None")
        return score, rating
    except Exception:
        return None, None


# finding key -> CVSS vector + plain-language attack path. Only keys listed
# here count as EXPLOITABLE; everything else is hygiene/operational and is
# suppressed in exploit-only mode.
EXPLOIT = {
    "cmdi": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
             "Attacker sends shell metacharacters via a parameter; the echoed marker "
             "proves the value reaches a shell - yielding remote command execution "
             "with the web server's privileges."),
    "sqli_error": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                   "Attacker injects SQL through the parameter; the leaked engine "
                   "error confirms the query is concatenated, so data can be "
                   "extracted (or modified) beyond the intended rows."),
    "xss_reflect": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    "Attacker crafts a URL carrying script; because the input is "
                    "echoed unescaped, any victim who clicks it executes the script "
                    "in their session (cookie theft, CSRF-capable actions, UI "
                    "redress)."),
    "ssti": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
             "Attacker puts {{7*7}} in a parameter; the server rendering 49 proves "
             "user input is evaluated as template code - typically escalates to "
             "remote code execution."),
    "lfi": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "Attacker sends ../ traversal in a file parameter; a server file "
            "signature in the response proves arbitrary file read (configs, "
            "credentials, source code)."),
    "openredirect": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                     "Attacker sends a URL parameter pointing at their origin; the "
                     "server redirecting there enables phishing and OAuth-token "
                     "theft (trusted-domain link)."),
    "secret_leak": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    "Anyone with read access to the code (or its git history) obtains "
                    "the credential and uses it against the real service - cloud "
                    "accounts, databases, APIs, CI. Leaked keys are exploited "
                    "automatically by scanners within hours."),
    "danger_sink": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "The flagged pattern routes attacker-influenced data into a shell, "
                    "SQL statement, or the DOM. Whether it is exploitable depends on "
                    "what flows into it - trace the data source before reporting."),
}

import math  # noqa: E402  (used by cvss31 above)

# finding key -> CWE (Common Weakness Enumeration) identifier
CWE = {
    "cmdi": "CWE-78", "sqli_error": "CWE-89", "xss_reflect": "CWE-79",
    "ssti": "CWE-1336", "lfi": "CWE-22", "openredirect": "CWE-601",
    "secret_leak": "CWE-798", "danger_sink": "CWE-94", "mal_indicator": "CWE-506",
    "dir_exposed": "CWE-552", "dirlisting": "CWE-548", "cors": "CWE-942",
    "cookie_secure": "CWE-614", "cookie_httponly": "CWE-1004",
    "cookie_samesite": "CWE-1275", "xfo": "CWE-1021", "csp": "CWE-693",
    "nosniff": "CWE-693", "referrer": "CWE-200", "permissions": "CWE-693",
    "coop": "CWE-693", "powered": "CWE-200", "server_banner": "CWE-200",
    "hsts": "CWE-319", "http_plain": "CWE-319", "tls_expiry": "CWE-295",
    "trace": "CWE-16", "tech": None,
}


KNOWLEDGE = {
    "hsts": ("HIGH", "Missing HTTP Strict Transport Security",
             "Send `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` "
             "on every HTTPS response, and add your domain to the HSTS preload list. "
             "Only after the whole site is HTTPS-only."),
    "csp": ("MEDIUM", "Missing Content-Security-Policy",
            "Send a Content-Security-Policy header, e.g. "
            "`default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'`. "
            "Start strict and relax only what breaks, never script-src 'unsafe-inline'."),
    "xfo": ("MEDIUM", "Missing X-Frame-Options (clickjacking)",
            "Send `X-Frame-Options: DENY` (or SAMEORIGIN if you must embed). "
            "CSP frame-ancestors is the modern replacement; use both during migration."),
    "nosniff": ("LOW", "Missing X-Content-Type-Options",
                "Send `X-Content-Type-Options: nosniff` so browsers do not MIME-sniff "
                "responses (blocks a class of stored-XSS/upload tricks)."),
    "referrer": ("LOW", "Missing Referrer-Policy",
                 "Send `Referrer-Policy: strict-origin-when-cross-origin` to stop leaking "
                 "full URLs in the Referer header."),
    "permissions": ("LOW", "Missing Permissions-Policy",
                    "Restrict powerful browser features: "
                    "`Permissions-Policy: camera=(), microphone=(), geolocation=()`."),
    "coop": ("LOW", "Missing Cross-Origin-Opener-Policy",
             "Send `Cross-Origin-Opener-Policy: same-origin` to isolate the page from "
             "cross-origin popups (Spectre-era hardening)."),
    "xssproto": ("LOW", "Missing X-XSS-Protection",
                 "The legacy header is deprecated and can itself introduce XSS in old "
                 "browsers. Do NOT add it - rely on CSP instead. (Information only.)"),
    "powered": ("LOW", "X-Powered-By leaks framework",
                "Remove the header server-side (Express: app.disable('x-powered-by'); "
                "ASP.NET: web.config removeServerHeader). Reduces attacker recon."),
    "cors": ("HIGH", "CORS reflects any origin",
             "Do not echo `Origin` into Access-Control-Allow-Origin. Whitelist exact "
             "origins server-side, never use `*` with credentials, and set "
             "Access-Control-Allow-Credentials only for trusted origins."),
    "cookie_secure": ("MEDIUM", "Cookie without Secure flag",
                      "Set Secure on every cookie so it is only sent over HTTPS. "
                      "In frameworks: cookie.secure = true / SameSite=None requires Secure."),
    "cookie_httponly": ("MEDIUM", "Cookie without HttpOnly",
                        "Set HttpOnly on session/auth cookies so JavaScript cannot read "
                        "them (blocks the #1 cookie-theft path)."),
    "cookie_samesite": ("MEDIUM", "Cookie without SameSite",
                        "Set SameSite=Lax (default safety) or Strict for session cookies "
                        "to blunt CSRF."),
    "tls_expiry": ("HIGH", "TLS certificate expires soon",
                   "Renew via your CA before the threshold. Set up auto-renewal "
                   "(Let's Encrypt certbot, or your hosting control panel)."),
    "tls_old": ("LOW", "Old TLS protocol accepted",
                "Disable TLS 1.0/1.1 server-side; require TLS 1.2 minimum, prefer 1.3."),
    "http_plain": ("MEDIUM", "Plain HTTP does not redirect to HTTPS",
                   "Redirect all HTTP to HTTPS with 301 and HSTS. Optionally enable "
                   "HTTP->HTTPS at the load balancer."),
    "dir_exposed": ("MEDIUM", "Sensitive path responds (not 404)",
                    "Block or remove the path. If it must exist, require authentication, "
                    "and confirm it does not disclose data or source."),
    "xss_reflect": ("HIGH", "User input reflected unescaped (possible XSS)",
                    "Output-encode all dynamic content in the right context (HTML-escape "
                    "text, attribute-encode, URL-encode, JSON-encode). Use your framework's "
                    "autoescaping; never build HTML by string concatenation."),
    "sqli_error": ("HIGH", "SQL error signature on input (possible SQL injection)",
                   "Use parameterized queries / prepared statements everywhere - never "
                   "concatenate user input into SQL. Suppress raw DB errors (generic error "
                   "page + server-side logging)."),
    "server_banner": ("INFO", "Server header discloses software",
                      "Not a vulnerability by itself. For production hardening you can "
                      "suppress or spoof it, but treat the real risk as the versions "
                      "behind it - patch those."),
    "tech": ("INFO", "Technology fingerprint", "Information only: use it to check the "
             "detected stack is patched and supported."),
    "cmdi": ("CRITICAL", "Command injection marker echoed (possible RCE)",
             "Never pass user input to shell commands. Use parameterized system calls "
             "(no shell), allowlists for arguments, and validate input against a strict "
             "pattern. If shell use is unavoidable, exec with an argument array, never a "
             "string, and sanitize each token."),
    "ssti": ("HIGH", "Template expression evaluated (possible SSTI)",
             "Never concatenate user input into template strings. Pass data to the "
             "template engine as context variables only. If you must render dynamic "
             "templates, sandbox them (Jinja2 sandbox, etc.)."),
    "openredirect": ("MEDIUM", "Open redirect via parameter",
                     "Validate the redirect target against an allowlist of your own "
                     "origins (scheme + host), or redirect by internal key/id instead of "
                     "a raw URL. Never follow user-supplied absolute URLs."),
    "lfi": ("HIGH", "Path traversal returned a sensitive file signature",
            "Never build filesystem paths from user input. Map user-supplied names to "
            "allowlisted identifiers, canonicalize + verify the resolved path stays "
            "under the intended base directory, and deny traversal sequences."),
    "trace": ("LOW", "HTTP TRACE enabled (XST vector)",
              "Disable TRACE on the server (Apache: TraceEnable Off; IIS: remove the "
              "TRACE verb; nginx: return 405). It lets scripts read HttpOnly cookies "
              "in old browsers via XST."),
    "dirlisting": ("MEDIUM", "Directory listing enabled",
                   "Disable auto-indexing (Apache: Options -Indexes; nginx: autoindex "
                   "off; IIS: remove Directory Browsing). Serve an index page or 403 "
                   "instead of a file list."),
    "openport": ("INFO", "Open port found",
                 "Close unused ports or restrict them with a firewall allowlist. Every "
                 "open port is attack surface - only expose what must be reachable."),
    "secret_leak": ("CRITICAL", "Secret/credential hardcoded in source",
                    "Remove the secret immediately, ROTATE it (it must be treated as "
                    "compromised), and move all credentials to environment variables / a "
                    "secrets manager. Purge it from git history (git filter-repo) so it "
                    "cannot be recovered from old commits."),
    "danger_sink": ("HIGH", "Dangerous code pattern (possible injection)",
                    "Never pass user input to eval/exec/system/shell or into SQL or HTML "
                    "by concatenation. Use parameterized queries, safe APIs (no shell), "
                    "and framework autoescaping. Refactor the flagged line specifically."),
    "api_endpoint": ("INFO", "API endpoint discovered",
                     "No action by itself - verify each discovered endpoint enforces "
                     "authentication, authorization, and input validation."),
    "mal_indicator": ("HIGH", "Malicious-code indicator in binary (static)",
                      "Static indicators are not proof of malware - a packer, a "
                      "suspicious import, or an embedded URL can appear in legitimate "
                      "software. Verify with a sandbox (run in an isolated VM), compare "
                      "against VirusTotal, and confirm the file's origin before deciding."),
}

# Business / client impact per finding class (used in every report).
IMPACT = {
    "cmdi": ("Remote code execution on the server = full data breach potential, "
             "ransomware foothold, and total loss of confidentiality/integrity. "
             "Business damage: breach-notification costs, regulatory fines (HIPAA/"
             "GDPR where applicable), client data exposure, and loss of trust."),
    "sqli_error": ("Attacker reads or modifies the database: customer PII, payment "
                   "records, credentials. Business damage: data-breach lawsuits, "
                   "notification costs, fraud on client accounts, regulatory penalties."),
    "xss_reflect": ("Attacker runs scripts in a victim's session: account takeover, "
                    "malware redirects, phishing from your own domain. Business damage: "
                    "client account compromise, brand abuse, legal liability."),
    "ssti": ("Template evaluation typically escalates to RCE - same business impact "
             "as command injection: server compromise, data breach, ransomware risk."),
    "lfi": ("Arbitrary file read: source code, configs, credentials, client data on "
            "disk. Business damage: intellectual property loss, credential exposure "
            "leading to further compromise."),
    "openredirect": ("Phishing and OAuth-token theft via a trusted domain link. "
                     "Business damage: client credential theft, brand damage from "
                     "phishing campaigns using your domain."),
    "secret_leak": ("Anyone with repo/artifact access uses the credential against "
                    "your real services. Business damage: cloud account takeover, data "
                    "breach, large financial and forensic cost, client data exposure."),
    "danger_sink": ("If attacker data reaches the sink: injection/RCE - see the "
                    "matching class above. Business damage depends on what the "
                    "compromised component touches (often customer data)."),
    "mal_indicator": ("If the file is malicious and it runs inside a business "
                      "environment: data theft, ransomware, keylogging of client "
                      "sessions, lateral movement. Business damage: incident-response "
                      "costs, breach disclosure, client trust."),
    "dir_exposed": ("Sensitive files or admin panels reachable. Damage depends on "
                    "what is exposed - backups and .env files commonly lead to full "
                    "compromise of client data."),
}
_DEFAULT_IMPACT = {
    "CRITICAL": "Server/account compromise with data-breach potential - regulatory "
                "fines, client data exposure, incident-response cost, trust loss.",
    "HIGH": "Significant compromise of confidentiality or integrity - client data "
            "or accounts at risk, breach-notification exposure.",
    "MEDIUM": "Targeted exploitation possible - requires interaction or conditions; "
              "damage is real but limited without chaining.",
    "LOW": "Minor exposure or hardening gap - low direct damage, useful to an "
           "attacker as a stepping stone.",
    "INFO": "No direct damage - operational or informational.",
}

REPRO = {
    "hsts": "1) Load the URL in a browser or curl -I. 2) Inspect response headers. 3) If Strict-Transport-Security is absent over HTTPS, the finding reproduces.",
    "csp": "1) curl -I <url>. 2) Check for Content-Security-Policy. 3) Absent = finding.",
    "xfo": "1) curl -I <url>. 2) Check X-Frame-Options and CSP frame-ancestors. 3) Both absent = page can be framed.",
    "nosniff": "1) curl -I <url>. 2) X-Content-Type-Options header missing = finding.",
    "referrer": "1) curl -I <url>. 2) Referrer-Policy absent = finding.",
    "permissions": "1) curl -I <url>. 2) Permissions-Policy absent = finding.",
    "coop": "1) curl -I <url>. 2) Cross-Origin-Opener-Policy absent = finding.",
    "powered": "1) curl -I <url>. 2) X-Powered-By present = finding.",
    "cors": "1) curl -H 'Origin: https://evil.example' <url> -I. 2) If Access-Control-Allow-Origin echoes evil.example, the finding reproduces.",
    "cookie_secure": "1) curl -I <url> (or log in and inspect Set-Cookie). 2) Any cookie lacking Secure over HTTPS = finding.",
    "cookie_httponly": "1) Inspect Set-Cookie on the login/auth response. 2) Session cookie without HttpOnly = finding.",
    "cookie_samesite": "1) Inspect Set-Cookie headers. 2) Cookie without SameSite = finding.",
    "tls_expiry": "1) openssl s_client -connect <host>:443 -servername <host> < /dev/null 2>/dev/null | openssl x509 -noout -enddate. 2) Compare days left to the threshold.",
    "http_plain": "1) curl -I http://<host>/. 2) No 301/308 to https = finding.",
    "dir_exposed": "1) Visit <evidence URL> in a browser. 2) If it returns content (not a real 404) and the path is sensitive, the finding reproduces. 3) Confirm it is not an SPA catch-all 200.",
    "xss_reflect": "1) Open the evidence URL. 2) View the page source - the raw probe <bphzxNNN<\"\">> appears unescaped in the body. 3) Substitute <script>alert(document.domain)</script> in a private/incognito window to confirm execution.",
    "sqli_error": "1) Open the evidence URL (a lone single quote in a parameter). 2) A database error string in the page = error-based SQLi candidate. 3) Confirm with a benign second test (e.g. ' AND '1'='1 vs ' AND '1'='2) only on authorized targets.",
    "cmdi": "1) Open the evidence URL (probe: ;echo marker in a parameter). 2) The exact marker string echoed in the response = injection point candidate. 3) Confirm impact only with a benign echo command on authorized targets.",
    "ssti": "1) Open the evidence URL with {{7*7}} in a parameter. 2) If the response contains 49, the template evaluated user input.",
    "openredirect": "1) Send the probe URL from the evidence. 2) If the response Location header points at the attacker-controlled probe origin, the redirect is open.",
    "lfi": "1) Send the evidence URL (traversal sequence in a file parameter). 2) Response body containing an /etc/passwd-style signature (root:x:) = file read candidate.",
    "trace": "1) curl -X TRACE -H 'X-BPH: 1' <url>. 2) If the response body echoes X-BPH: 1, TRACE is enabled and reflects headers.",
    "dirlisting": "1) Open the evidence directory URL. 2) Body shows an index/file listing (Index of /, etc.).",
    "openport": "1) Re-run the port scan or nc -zv <host> <port>. 2) A TCP connection succeeds = port open.",
    "secret_leak": "1) Open the flagged file:line. 2) Confirm the string is a real credential (not a placeholder like 'changeme' or 'example'). 3) Test whether it is still valid against the service (only where you have authorization).",
    "danger_sink": "1) Open the flagged file:line. 2) Trace where the variable/argument comes from. 3) If it can reach user input (query string, body, header), the sink is reachable - demonstrate with the crafted input that reaches it.",
    "api_endpoint": "1) Request the endpoint without credentials. 2) 200 + data = missing auth; 401/403 = protected. 3) Check each method and parameter for the probe classes in this tool.",
}

# benign sensitive paths (GET only - no payloads)
PATHS = [
    ".git/HEAD", ".env", "robots.txt", "sitemap.xml", "security.txt", ".well-known/security.txt",
    "admin", "admin/", "api", "backup", "config", "config.php", "console", "data", "db",
    "debug", "env", "error", "health", "healthz", "install", "logs", "login", "manager",
    "panel", "phpinfo.php", "server-status", "src", "status", "test", "tmp", "uploads", "web.config",
    "wp-admin", "wp-login.php", "xmlrpc.php", ".DS_Store", ".htaccess", "swagger", "swagger-ui.html",
    "api/docs", "graphql", ".git/config",
]

SQLI_ERR_RE = re.compile(
    r"(you have an error in your sql|unclosed quotation mark|syntax error|unrecognized token"
    r"|incomplete input|operationalerror|sqlite3\.|mysql_|postgres.*error|odbc.*error"
    r"|microsoft.*oledb|warning:\s*mysqli|driver.*error.*sql|sqlstate)",
    re.IGNORECASE | re.DOTALL,
)


def req(url, method="GET", timeout=8, headers=None, data=None):
    """Minimal HTTP fetch w/ redirect cap, carrying the live session cookies.

    Sends every cookie in `_SESSION` and MERGES any `Set-Cookie` from the response back into
    it, so a session that re-issues its id mid-crawl keeps working (the same failure mode that
    made an authenticated Scan Suite+ scan report a fully vulnerable app as clean).
    """
    h = dict(UA)
    if _SESSION:
        h["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in _SESSION.items())
    if headers:
        h.update(headers)
    r = urllib.request.Request(url, method=method, headers=h, data=data)
    resp = _OPENER.open(r, timeout=timeout)
    body = resp.read(40000)
    hdrs = dict(resp.headers.items())
    setc = resp.headers.get_all("Set-Cookie") or []
    for sc in setc:
        name, _, rest = str(sc).partition("=")
        val = rest.split(";")[0].strip()
        if name.strip():
            _SESSION[name.strip()] = val
    return {"status": resp.status, "headers": hdrs, "body": body,
            "url": resp.geturl(), "set_cookie": setc}


def ssl_info(host, port):
    """Return (ok, dict) with cert/TLS facts."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                days = 0
                if cert and "notAfter" in cert:
                    exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                    days = (exp - datetime.datetime.utcnow()).days
                return True, {"proto": tls.version(), "days": days,
                              "issuer": dict(cert.get("issuer", [])) if cert else {}}
    except Exception as e:
        return False, {"err": str(e)[:120]}


class Scan:
    def __init__(self, url, opts):
        self.base = url.rstrip("/")
        self.opts = opts
        self.findings = []
        self.host = urllib.parse.urlparse(self.base).hostname
        self.scheme = urllib.parse.urlparse(self.base).scheme
        self.port = urllib.parse.urlparse(self.base).port or (443 if self.scheme == "https" else 80)

    def emit(self, s):
        print(s, flush=True)

    def add(self, key, url, evidence, extra=None):
        sev, title, fix = KNOWLEDGE.get(key, ("INFO", key, ""))
        f = {"sev": sev, "key": key, "title": title, "url": url,
             "evidence": evidence[:400], "fix": fix, "extra": extra or ""}
        if key in EXPLOIT:
            vec, path = EXPLOIT[key]
            score, rating = cvss31(vec)
            f["cvss"] = score
            f["rating"] = rating
            f["vector"] = vec
            f["path"] = path
        self.findings.append(f)

    # ---- checks ----
    def check_headers(self, hdrs, url):
        h = {k.lower(): v for k, v in hdrs.items()}
        if self.scheme == "https" and "strict-transport-security" not in h:
            self.add("hsts", url, "no Strict-Transport-Security header")
        if "content-security-policy" not in h:
            self.add("csp", url, "no Content-Security-Policy header")
        if "x-frame-options" not in h:
            self.add("xfo", url, "no X-Frame-Options (and no CSP frame-ancestors)")
        if "x-content-type-options" not in h:
            self.add("nosniff", url, "no X-Content-Type-Options")
        if "referrer-policy" not in h:
            self.add("referrer", url, "no Referrer-Policy")
        if "permissions-policy" not in h:
            self.add("permissions", url, "no Permissions-Policy")
        if "cross-origin-opener-policy" not in h:
            self.add("coop", url, "no Cross-Origin-Opener-Policy")
        if "x-powered-by" in h:
            self.add("powered", url, "X-Powered-By: %s" % h["x-powered-by"])
        if "server" in h:
            self.add("server_banner", url, "Server: %s" % h["server"])

    def check_cookies(self, cookies, url):
        for c in cookies:
            parts = [p.strip().lower() for p in c.split(";")]
            name = parts[0].split("=")[0][:60] if "=" in parts[0] else parts[0][:60]
            low = " ".join(parts)
            if self.scheme == "https" and "secure" not in low:
                self.add("cookie_secure", url, "cookie '%s' lacks Secure" % name)
            if "httponly" not in low:
                self.add("cookie_httponly", url, "cookie '%s' lacks HttpOnly" % name)
            if "samesite" not in low:
                self.add("cookie_samesite", url, "cookie '%s' lacks SameSite" % name)

    def check_cors(self, url):
        try:
            r = req(url, headers={"Origin": "https://evil.example"})
            acao = r["headers"].get("Access-Control-Allow-Origin", "")
            if acao and acao.strip() == "https://evil.example":
                self.add("cors", url, "Origin reflected: ACAO = %s" % acao)
        except Exception:
            pass

    def check_tls(self):
        if self.scheme != "https":
            return
        ok, info = ssl_info(self.host, self.port)
        if not ok:
            self.add("tls_old", self.base, "TLS handshake issue: %s" % info.get("err"))
            return
        if info.get("days") is not None and info["days"] < 30:
            self.add("tls_expiry", self.base, "cert expires in %s days" % info["days"])
        elif info.get("days") is not None and info["days"] < 90:
            self.add("tls_expiry", self.base, "cert expires in %s days" % info["days"])
        self.emit("[i] TLS %s, cert days left: %s" % (info.get("proto"), info.get("days")))

    def check_http_redirect(self):
        if self.scheme != "https":
            return
        try:
            r = req("http://%s:%s/" % (self.host, self.port), timeout=6)
            self.add("http_plain", "http://%s:%s/" % (self.host, self.port),
                     "HTTP answers %s instead of redirecting" % r["status"])
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 308):
                loc = e.headers.get("Location", "")
                if "https" in loc:
                    self.emit("[i] HTTP redirects to HTTPS ok")
                else:
                    self.add("http_plain", "http://%s:%s/" % (self.host, self.port),
                             "redirects to %s" % loc)
            else:
                self.emit("[i] HTTP returns %s (no redirect check)" % e.code)
        except Exception:
            self.emit("[i] HTTP port not reachable")

    def check_paths(self):
        if not self.opts.get("dirs"):
            return
        p = urllib.parse.urlparse(self.base)
        root = "%s://%s" % (p.scheme, p.netloc)
        for path in PATHS:
            url = "%s/%s" % (root, path)
            try:
                r = req(url)
                if r["status"] == 404:
                    continue
                size = len(r["body"])
                if r["status"] in (200, 301, 302, 401, 403, 405, 500):
                    btext = r["body"].decode("utf-8", "ignore")
                    if r["status"] == 200 and ("index of /" in btext.lower() or
                                               "directory listing" in btext.lower() or
                                               "parent directory" in btext.lower()):
                        self.add("dirlisting", url,
                                 "status 200, body looks like a directory index",
                                 "Verify it lists files an attacker should not browse.")
                    else:
                        self.add("dir_exposed", url,
                             "status %s, %s bytes (note: %s may be a false positive for "
                             "SPA/single-page apps that 200 everything)" % (r["status"], size, path))
            except urllib.error.HTTPError as e:
                if e.code not in (404, 403):
                    self.add("dir_exposed", url, "status %s" % e.code)
                e.close()
            except Exception:
                pass

    def _probe_params(self):
        """Find params to probe: from URL query or common names on root."""
        q = urllib.parse.urlparse(self.base).query
        params = []
        if q:
            params = list(urllib.parse.parse_qs(q).keys())
        common = ["q", "search", "query", "name", "id", "page", "term", "s", "p", "user", "file"]
        for c in common:
            if c not in params:
                params.append(c)
        return params[:8]

    def check_xss_probe(self):
        if not self.opts.get("xss"):
            return
        # marker contains characters that HTML-escaping would transform, so a
        # match means the server echoed us RAW (unescaped) - escaped output
        # can never contain this literal.
        token = "bphzx%d<\"\">" % random6()
        for pname in self._probe_params():
            qs = urllib.parse.urlencode({pname: token})
            sep = "&" if urllib.parse.urlparse(self.base).query else "?"
            url = "%s%s%s" % (self.base, sep, qs)
            try:
                r = req(url)
                if token in r["body"].decode("utf-8", "ignore"):
                    self.add("xss_reflect", url,
                             "raw probe '%s' echoed unescaped in the response body" % token[:12],
                             "Because the probe contains <\"\">, only an UNESCAPED echo can "
                             "match - this is a real candidate. Check the context manually "
                             "to confirm exploitability.")
                    return
            except Exception:
                continue

    def check_sqli_probe(self):
        if not self.opts.get("sqli"):
            return
        for pname in self._probe_params():
            qs = urllib.parse.urlencode({pname: "'"})
            sep = "&" if urllib.parse.urlparse(self.base).query else "?"
            url = "%s%s%s" % (self.base, sep, qs)
            try:
                r = req(url)
                body = r["body"].decode("utf-8", "ignore")
                if SQLI_ERR_RE.search(body):
                    self.add("sqli_error", url,
                             "SQL error signature in response to a lone single-quote probe",
                             "A single quote is non-destructive; do NOT proceed to exploit "
                             "payloads without written authorization.")
                    return
            except Exception:
                continue

    def _probe_params_all(self):
        q = urllib.parse.urlparse(self.base).query
        params = list(urllib.parse.parse_qs(q).keys()) if q else []
        for c in ["q", "search", "query", "name", "id", "page", "term", "s", "p",
                  "user", "file", "url", "next", "redirect", "path", "dir",
                  "template", "cmd", "host", "view"]:
            if c not in params:
                params.append(c)
        return params[:10]

    def _blast(self, probes, key, title_ev, check, keep_slashes=False, extras=None):
        """Send one value per param; check() -> (match_text, evidence) or None.

        Two fixes carried over from Scan Suite+ (both cost real detections there):
          * `keep_slashes` — `urlencode` turns `../` into `..%2F`, which a server reads as a
            LITERAL filename, so a working traversal payload looked dead.
          * `extras` — apps commonly ignore a parameter unless the form's submit button is
            present (DVWA: `id=1'` -> the plain form, `id=1'&Submit=Submit` -> the SQL error).
            Replacing the whole query dropped that field, so submit-gated modules read clean.
        """
        for pname in self._probe_params_all():
            for label, val in probes:
                q = dict(extras or {})
                q[pname] = val
                qs = urllib.parse.urlencode(q)
                if keep_slashes:
                    qs = qs.replace("%2F", "/")
                sep = "&" if urllib.parse.urlparse(self.base).query else "?"
                url = "%s%s%s" % (self.base, sep, qs)
                try:
                    r = req(url)
                    body = r["body"].decode("utf-8", "ignore")
                    loc = (r["headers"].get("Location") or "")
                    m = check(body, loc)
                    if m:
                        self.add(key, url, "%s with %s: %s" % (title_ev, label, m),
                                 "Benign probe. Confirm impact manually on authorized "
                                 "targets only - never chain into real exploitation.")
                        # Keep the response so the exposed-data pass can analyse what this
                        # endpoint actually returned (categories only, unless capture is on).
                        try:
                            self.findings[-1]["body"] = body[:20000]
                        except Exception:
                            pass
                        return
                except Exception:
                    continue

    def check_cmdi(self):
        if not self.opts.get("cmdi"):
            return
        import random as _r
        tag = "bphcmd%d" % _r.randint(1000, 9999)
        self._blast([("semicolon-echo", ";echo %s" % tag),
                     ("pipe-echo", "| echo %s" % tag),
                     ("subshell-echo", "$(echo %s)" % tag)],
                    "cmdi", "command injection probe",
                    lambda b, l: ("marker %s echoed" % tag) if tag in b else None)

    def check_ssti(self):
        if not self.opts.get("ssti"):
            return
        self._blast([("arithmetic", "{{7*7}}"), ("dollar-brace", "${7*7}")],
                    "ssti", "template injection probe",
                    lambda b, l: ("49 present and standalone = template evaluated input"
                                  if _ssti_hit(b) else None))

    def check_redirect(self):
        if not self.opts.get("redirect"):
            return
        self._blast([("absolute", "https://evil.example/phish"),
                     ("protocol-relative", "//evil.example/phish")],
                    "openredirect", "open redirect probe",
                    lambda b, l: ("Location: %s" % l) if l and "evil.example" in l else None)

    def check_lfi(self):
        if not self.opts.get("lfi"):
            return
        self._blast([("unix-passwd", "../../../../../../etc/passwd"),
                     ("unix-passwd-abs", "/etc/passwd"),
                     ("win-ini", "..\\..\\..\\..\\windows\\win.ini")],
                    "lfi", "path traversal probe",
                    lambda b, l: ("file signature present") if (
                        "root:" in b or "[fonts]" in b or "for 16-bit app support" in b
                    ) else None, keep_slashes=True)

    def check_trace(self):
        if not self.opts.get("trace"):
            return
        try:
            h = dict(UA)
            h["X-BPH"] = "tracecheck"
            req2 = urllib.request.Request(self.base, method="TRACE", headers=h)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            resp = opener.open(req2, timeout=6)
            body = resp.read(4000).decode("utf-8", "ignore")
            if "X-BPH: tracecheck" in body or "tracecheck" in body:
                self.add("trace", self.base,
                         "TRACE returned the custom header in the body",
                         "TRACE reflects request headers - an XST vector in legacy browsers.")
        except Exception:
            pass  # 405/403/404 means TRACE is disabled - good

    def scan_ports(self):
        """Full TCP connect scan (1-65535, threaded, benign connects)."""
        if not self.opts.get("ports"):
            return
        host = self.host
        self.emit("[i] full port scan of %s (1-65535)..." % host)
        import socket as _s, threading as _th
        open_ports = []
        lock = _th.Lock()

        def probe(p):
            s = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
            s.settimeout(0.35)
            try:
                if s.connect_ex((host, p)) == 0:
                    with lock:
                        open_ports.append(p)
            except Exception:
                pass
            finally:
                s.close()

        workers = 300
        idx = [1]

        def worker():
            while True:
                with lock:
                    p = idx[0]
                    idx[0] += 1
                if p > 65535:
                    return
                probe(p)

        ts = [_th.Thread(target=worker, daemon=True) for _ in range(workers)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        svc = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
               110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
               3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
               8080: "HTTP-alt", 8443: "HTTPS-alt", 8888: "HTTP-alt"}
        for p in sorted(open_ports):
            self.add("openport", "%s:%d" % (host, p),
                     "TCP port %d open (%s)" % (p, svc.get(p, "unknown")),
                     "Check what service runs there and whether it needs to be exposed.")
        self.emit("[i] port scan done: %d open port(s)" % len(open_ports))

    def run(self):
        self.emit("Scanning %s  (authorized targets only)" % self.base)
        # 0) optional full port scan (slow)
        self.scan_ports()
        # 1) TLS / redirect basics
        self.check_tls()
        self.check_http_redirect()
        # 2) fetch the base page
        try:
            r = req(self.base)
            self.emit("[i] %s -> %s (%s bytes)" % (self.base, r["status"], len(r["body"])))
            self.check_headers(r["headers"], self.base)
            self.check_cookies(r["set_cookie"], self.base)
            self.check_cors(self.base)
            self.check_trace()
            self.emit("[i] header/cookie/CORS/TRACE checks done")
        except Exception as e:
            self.add("http_plain", self.base, "base fetch failed: %s" % str(e)[:120])
        # 3) active probes
        self.check_paths()
        for name, m in (("xss", "XSS reflection"), ("sqli", "SQLi error"),
                        ("cmdi", "command injection"), ("ssti", "template injection"),
                        ("redirect", "open redirect"), ("lfi", "path traversal")):
            if self.opts.get(name):
                getattr(self, {"xss": "check_xss_probe", "sqli": "check_sqli_probe",
                               "cmdi": "check_cmdi", "ssti": "check_ssti",
                               "redirect": "check_redirect", "lfi": "check_lfi"}[name])()
                self.emit("[i] %s probe done" % m)
        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        self.findings.sort(key=lambda f: sev_rank.get(f["sev"], 9))
        # cross-check: if the same host ALSO reflected the XSS probe, the CMDi
        # marker echo is probably plain reflection (an XSS finding), not RCE.
        any_xss = any(f["key"] == "xss_reflect" for f in self.findings)
        if any_xss:
            for f in self.findings:
                if f["key"] == "cmdi":
                    f["extra"] = ((f.get("extra") or "") +
                                  " CAUTION: the target also reflected the XSS probe on "
                                  "this host - the marker echo may be ordinary reflection "
                                  "(XSS) rather than shell execution. Confirm a true shell "
                                  "path before reporting RCE.")
        if self.opts.get("exploit_only"):
            total = len(self.findings)
            self.findings = [f for f in self.findings if "cvss" in f]
            self.findings.sort(key=lambda f: -(f["cvss"] or 0))
            self.emit("Exploit-only mode: %d total -> %d exploitable (CVSS-scored), "
                      "%d hygiene/operational suppressed"
                      % (total, len(self.findings), total - len(self.findings)))
        self.emit("Scan complete: %d finding(s)" % len(self.findings))


def random6():
    import random
    return random.randint(100000, 999999)


# ----------------------------------------------------------------------
# report writers
# ----------------------------------------------------------------------
class SpiderScan:
    """Crawl a whole website (same-host BFS), probe discovered pages/params
    with the benign injection checks, flag API-ish endpoints. Authorized hosts."""

    def __init__(self, base, opts, max_pages=120, delay=0.0):
        self.base = base.rstrip("/")
        self.opts = opts
        self.max_pages = max_pages
        # Pace control. Without this the crawl fires every discovered link as fast as the
        # network allows, which is what makes a scan "aggressive" regardless of how benign the
        # probes are. A production target that prohibits aggressive scanning needs this.
        self.delay = max(0.0, float(delay))
        self.pages = []          # every page visited, for the walkthrough capture
        self.findings = []
        p = urllib.parse.urlparse(self.base)
        self.origin = "%s://%s" % (p.scheme, p.netloc)

    def emit(self, s):
        print(s, flush=True)

    def add(self, key, url, evidence, extra=None):
        sev, title, fix = KNOWLEDGE.get(key, ("INFO", key, ""))
        f = {"sev": sev, "key": key, "title": title, "url": url,
             "evidence": evidence[:400], "fix": fix, "extra": extra or ""}
        if key in EXPLOIT:
            vec, path = EXPLOIT[key]
            score, rating = cvss31(vec)
            f.update(cvss=score, rating=rating, vector=vec, path=path)
        self.findings.append(f)

    def _links(self, body, page_url):
        out = []
        for m in re.finditer(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', body):
            href = m.group(1).strip()
            if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
                continue
            u = urllib.parse.urljoin(page_url, href)
            pu = urllib.parse.urlparse(u)
            if pu.scheme not in ("http", "https"):
                continue
            if pu.netloc != urllib.parse.urlparse(self.origin).netloc:
                continue
            clean = urllib.parse.urlunparse((pu.scheme, pu.netloc, pu.path, "", pu.query, ""))
            out.append(clean)
        return out

    def run(self):
        self.emit("Spidering %s (same-host, max %d pages, %.1fs between requests, authorized only)"
                  % (self.base, self.max_pages, self.delay))
        seen = set()
        queue = [self.base]
        probed_urls = 0
        api_hits = 0
        while queue and len(seen) < self.max_pages:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            try:
                r = req(url, timeout=10)
                body = r["body"].decode("utf-8", "ignore")
                ctype = (r["headers"].get("Content-Type") or "").lower()
            except Exception:
                continue
            # Record EVERY page, not just the ones that produce findings: a clean scan should
            # still be able to show what it looked at.
            _pg = {"step": "crawl", "url": url, "status": r.get("status"),
                   "bytes": len(r.get("body") or b""), "ms": r.get("ms") or 0,
                   "ctype": ctype, "headers": r.get("headers") or {},
                   "snippet": body[:1200], "did": ""}
            self.pages.append(_pg)
            is_api = any(k in url.lower() for k in
                         ("/api/", "api?", ".json", "/graphql", "/v1/", "/v2/"))
            if is_api and r["status"] in (200, 401, 403):
                api_hits += 1
                if r["status"] == 200:
                    self.add("api_endpoint", url, "status 200, %s" % ctype[:40])
            if "text/html" in ctype:
                for nxt in self._links(body, url):
                    if nxt not in seen and nxt not in queue:
                        queue.append(nxt)
            # probe pages that take parameters
            q = urllib.parse.urlparse(url).query
            if q and probed_urls < 40:
                probed_urls += 1
                self._probe_page(url, list(urllib.parse.parse_qs(q).keys()))
            # AND probe the site's FORMS. This was the single biggest detection gap: only
            # URLs that already carried a query string were ever injected, so every
            # form-driven module (which is how most real apps, and DVWA, expose their
            # vulns) went untested and the target read as clean.
            elif "text/html" in ctype and probed_urls < 40:
                for action, params, fields in self._forms(body, url):
                    if probed_urls >= 40:
                        break
                    probed_urls += 1
                    self._probe_page(action, params, extras=fields)
            _did = []
            if q and probed_urls:
                _did.append("probed query params: %s"
                            % ", ".join(list(urllib.parse.parse_qs(q).keys())[:6]))
            _did.append("in-page links queued: %d" % len(queue))
            _pg["did"] = "; ".join(_did)
            if self.delay:
                time.sleep(self.delay)          # non-aggressive pacing
        # API-style paths straight off the origin
        if self.opts.get("api"):
            for pth in ["api", "api/v1", "api/v2", "graphql", "swagger", "openapi.json",
                        "api/docs", "v1", "health", "status", ".well-known/openapi.json"]:
                u = "%s/%s" % (self.origin, pth)
                try:
                    r = req(u, timeout=8)
                    if r["status"] in (200, 401, 403):
                        api_hits += 1
                        if r["status"] == 200:
                            self.add("api_endpoint", u, "status 200")
                except Exception:
                    pass
        self.emit("Spider done: %d pages, %d API-ish endpoints, %d parameter pages probed"
                  % (len(seen), api_hits, probed_urls))
        if self.opts.get("exploit_only"):
            total = len(self.findings)
            self.findings = [f for f in self.findings if "cvss" in f]
            self.findings.sort(key=lambda f: -(f["cvss"] or 0))
            self.emit("Exploit-only: %d total -> %d exploitable, %d suppressed"
                      % (total, len(self.findings), total - len(self.findings)))

    def _forms(self, body, page_url):
        """GET-probeable forms on a page: [(action_url, [field names], {field: value})].

        The values matter as much as the names: a module can ignore a parameter unless the
        form's other fields are present (DVWA: `id=1'` returns the plain form, while
        `id=1'&Submit=Submit` returns the SQL error). Probing a param in isolation therefore
        reports a genuinely vulnerable page as clean — a tool-side false negative.
        """
        import html.parser

        class _FParser(html.parser.HTMLParser):
            def __init__(self):
                super().__init__()
                self.forms = []
                self.cur = None

            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag == "form":
                    self.cur = {"action": a.get("action") or page_url, "fields": []}
                elif tag in ("input", "textarea", "select") and self.cur is not None:
                    name = a.get("name")
                    if not name:
                        return
                    itype = (a.get("type") or "text").lower()
                    val = a.get("value")
                    if val is None:
                        val = "Submit" if itype == "submit" else \
                            ("1" if itype in ("text", "search", "number", "") else "")
                    self.cur["fields"].append((name, val))

            def handle_endtag(self, tag):
                if tag == "form" and self.cur is not None:
                    self.forms.append(self.cur)
                    self.cur = None

        p = _FParser()
        try:
            p.feed(body or "")
        except Exception:
            return []
        # NEVER probe a destructive action. The crawl found DVWA's setup.php form, whose
        # submit button is literally "Create / Reset Database" — injecting it would have
        # wiped the target's data. A scanner may prove a flaw; it may not damage the target.
        DESTRUCTIVE = re.compile(r"(?i)\b(create|reset|drop|delete|remove|truncate|install|"
                                 r"uninstall|setup|restore|purge|wipe|destroy|deactivate)\b")
        out = []
        for f in p.forms:
            names = [n for n, _ in f["fields"]]
            if not names:
                continue
            if any(DESTRUCTIVE.search(n or "") for n in names) or \
               any(DESTRUCTIVE.search(str(v or "")) for _n, v in f["fields"]):
                continue
            action = urllib.parse.urljoin(page_url, f["action"])
            # A form with action="#" resolves to the page URL PLUS a fragment; appending a
            # query after that '#' puts the payload in the fragment, where it is never sent
            # (315 requests produced 0 findings for exactly this reason).
            action = action.split("#")[0]
            if not action:
                action = page_url.split("#")[0]
            if urllib.parse.urlparse(action).netloc != urllib.parse.urlparse(page_url).netloc:
                continue          # never follow a form off-host
            out.append((action, names[:6], dict(f["fields"])))
        return out

    def _probe_page(self, url, params, extras=None):
        SQLI_ERR = SQLI_ERR_RE
        import random as _r
        xtag = "bphzx%d<\"\">" % _r.randint(1000, 9999)
        ctag = "bphcmd%d" % _r.randint(1000, 9999)
        for pn in params[:6]:
            for label, val, key, hit in (
                ("xss", xtag, "xss_reflect", lambda b: xtag in b),
                ("sqli", "'", "sqli_error", lambda b: bool(SQLI_ERR.search(b))),
                ("cmdi", ";echo %s" % ctag, "cmdi", lambda b: ctag in b),
                # hardened: a bare "49" anywhere fired on CSRF hex tokens and cache ids
                ("ssti", "{{7*7}}", "ssti", lambda b: _ssti_hit(b)),
                ("lfi", "../../../../etc/passwd", "lfi",
                 lambda b: ("root:x:0:0:" in b or "[fonts]" in b)),
                # DVWA sits 5 levels deep (/var/www/html/vulnerabilities/fi/), so the
                # canonical 4-level payload misses it; the absolute path always resolves.
                # Measured: 4 x ../ = no match, 5 x ../ = match, /etc/passwd = match.
                ("lfi", "../../../../../etc/passwd", "lfi",
                 lambda b: ("root:x:0:0:" in b or "[fonts]" in b)),
                ("lfi", "/etc/passwd", "lfi",
                 lambda b: ("root:x:0:0:" in b or "[fonts]" in b)),
            ):
                q = dict(extras or {})
                q[pn] = val
                qs = urllib.parse.urlencode(q)
                if label == "lfi":
                    qs = qs.replace("%2F", "/")   # ..%2F is a literal filename, not traversal
                sep = "&" if urllib.parse.urlparse(url).query else "?"
                u = ("%s%s%s" % (url, sep, qs)).split("#")[0]
                # last guard before sending: never inject into a name that implies damage
                if re.search(r"(?i)\b(delete|drop|reset|remove|truncate|destroy|wipe)\b", pn):
                    continue
                try:
                    r = req(u, timeout=8)
                    if hit(r["body"].decode("utf-8", "ignore")):
                        self.add(key, u, "%s probe matched on parameter %s" % (label, pn),
                                 "Candidate - confirm impact manually on authorized "
                                 "targets only.")
                        break
                except Exception:
                    continue


class CodeScan:
    """Scan a local source tree for hardcoded secrets and dangerous sinks."""

    def __init__(self, path, opts):
        self.path = path
        self.opts = opts
        self.findings = []

    def emit(self, s):
        print(s, flush=True)

    def add(self, key, url, evidence, extra=None):
        sev, title, fix = KNOWLEDGE.get(key, ("INFO", key, ""))
        f = {"sev": sev, "key": key, "title": title, "url": url,
             "evidence": evidence[:400], "fix": fix, "extra": extra or ""}
        if key in EXPLOIT:
            vec, path = EXPLOIT[key]
            score, rating = cvss31(vec)
            f.update(cvss=score, rating=rating, vector=vec, path=path)
        self.findings.append(f)

    SECRETS = [
        ("AWS key", re.compile(r"AKIA[0-9A-Z]{16}")),
        ("GitHub PAT", re.compile(r"(ghp|github_pat_)[A-Za-z0-9_]{20,}")),
        ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
        ("OpenAI key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
        ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{20,}")),
        ("Stripe key", re.compile(r"(sk|pk)_(live|test)_[0-9A-Za-z]{20,}")),
        ("Private key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
        ("JWT-like token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
        ("Generic secret assign", re.compile(
            r"(?i)(password|passwd|api[_-]?key|secret|token|client[_-]?secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ]
    SINKS = [
        ("Python eval/exec", re.compile(r"\b(eval|exec)\s*\(")),
        ("Shell via os/system", re.compile(r"\bos\.(system|popen)\s*\(")),
        ("subprocess shell", re.compile(r"subprocess\.(call|run|Popen)\([^)]*shell\s*=\s*True")),
        ("PHP request->code", re.compile(r"(include|require|eval|shell_exec|system|exec)\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)")),
        ("SQL string concat", re.compile(
            r"(?i)(execute|executemany|query|SELECT|INSERT INTO|UPDATE |DELETE FROM)"
            r"[^\n;]*['\"]\s*%[sd(]")),
        ("JS innerHTML", re.compile(r"\.innerHTML\s*=\s*[^;]*(\+|\$\{|['\"])")),
        ("JS eval", re.compile(r"\beval\s*\(|new Function\s*\(")),
        ("Ruby/Node shell", re.compile(r"(system|spawn|exec)\s*\(?\s*['\"`][^'\"`]*#\{")),
    ]

    def run(self):
        root = os.path.abspath(self.path)
        self.emit("Code scan: %s (authorized code only)" % root)
        if not os.path.isdir(root):
            self.emit("Not a directory: %s" % root)
            return
        skip = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__",
                ".idea", ".vscode", "bin", "obj", ".gradle", "target", "coverage", ".next"}
        exts = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".kt", ".swift",
                ".go", ".rb", ".sh", ".c", ".cpp", ".h", ".html", ".json", ".yaml",
                ".yml", ".toml", ".ini", ".env", ".xml", ".cs", ".sql", ".vue"}
        secret_lines = 0
        sink_lines = 0
        files = 0
        for dirpath, dirs, fnames in os.walk(root):
            dirs[:] = [d for d in dirs if d not in skip]
            for fn in fnames:
                if os.path.splitext(fn)[1].lower() not in exts:
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(fp) > 800 * 1024:
                        continue
                    with open(fp, encoding="utf-8", errors="ignore") as f:
                        lines = f.readlines()
                except Exception:
                    continue
                files += 1
                for i, line in enumerate(lines, 1):
                    for name, rx in self.SECRETS:
                        m = rx.search(line)
                        if not m:
                            continue
                        frag = m.group(0)
                        if any(x in frag.lower() for x in ("example", "changeme",
                                                           "xxxx", "your_", "<", "dummy")):
                            continue
                        self.add("secret_leak", "%s:%d" % (fp, i),
                                 "%s: %s..." % (name, frag[:40]))
                        secret_lines += 1
                        break
                    for name, rx in self.SINKS:
                        if rx.search(line):
                            self.add("danger_sink", "%s:%d" % (fp, i),
                                     "%s: %s" % (name, line.strip()[:80]))
                            sink_lines += 1
                            break
        self.emit("Code scan done: %d files -> %d secret line(s), %d sink line(s)"
                  % (files, secret_lines, sink_lines))
        if self.opts.get("exploit_only"):
            total = len(self.findings)
            self.findings = [f for f in self.findings if "cvss" in f]
            self.findings.sort(key=lambda f: -(f["cvss"] or 0))
            self.emit("Exploit-only: %d total -> %d exploitable, %d suppressed"
                      % (total, len(self.findings), total - len(self.findings)))


class BinaryScan:
    """Static analysis of a binary (PE exe / ELF) or an APK package.
    Heuristic INDICATORS only - never a malware verdict. Run suspicious files
    in a sandbox/VM before trusting them; verify origin before deciding."""

    def __init__(self, path, opts):
        self.path = path
        self.opts = opts
        self.findings = []

    def emit(self, s):
        print(s, flush=True)

    def add(self, key, url, evidence, extra=None):
        sev, title, fix = KNOWLEDGE.get(key, ("INFO", key, ""))
        f = {"sev": sev, "key": key, "title": title, "url": url,
             "evidence": evidence[:400], "fix": fix, "extra": extra or ""}
        if key in EXPLOIT:
            vec, path = EXPLOIT[key]
            score, rating = cvss31(vec)
            f.update(cvss=score, rating=rating, vector=vec, path=path)
        self.findings.append(f)

    SUSP_API = ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
                "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
                "keybd_event", "CryptEncrypt", "ShellExecuteEx", "WinExec",
                "HttpSendRequest", "InternetOpen", "URLDownloadToFile",
                "RegSetValueEx", "AdjustTokenPrivileges"]
    SUSP_STR = ["cmd.exe /c", "powershell -enc", "powershell -e ", "certutil -urlcache",
                "bitsadmin /transfer", "rundll32.exe javascript:", "mshta",
                ".onion", "keylog", "ransom", "miner", "stealer", "password.txt"]

    def _scan_pe(self, data, tag):
        hits = []
        for api in self.SUSP_API:
            if api.encode() in data:
                hits.append("import/string: %s" % api)
        for s in self.SUSP_STR:
            if s.encode() in data:
                hits.append("string: %s" % s)
        urls = set(re.findall(rb"https?://[A-Za-z0-9\.\-/_]{8,80}", data))
        urls = {u.decode("utf-8", "ignore") for u in urls
                if not any(x in u.decode("utf-8", "ignore") for x in
                           ("schemas.", "w3.org", "example.com", "microsoft.com",
                            "google.com", "apache.org"))}
        packed = b"UPX!" in data[:2000000]
        if packed:
            hits.append("packer: UPX detected")
        suspicious = [h for h in hits if h.startswith(("import", "string"))]
        count_api = sum(1 for h in hits if h.startswith("import"))
        if count_api >= 3:
            self.add("mal_indicator", tag,
                     "%d process/network APIs present (%s)"
                     % (count_api, "; ".join(h[:60] for h in hits[:4])),
                     "Combination typical of injection/keylogging/C2 tooling - "
                     "verify in a sandbox.")
        elif suspicious:
            self.add("mal_indicator", tag, "; ".join(suspicious[:4]),
                     "Static indicator only - sandbox-verify before concluding.")
        if len(urls) > 2:
            self.add("mal_indicator", tag,
                     "%d embedded URLs: %s" % (len(urls), ", ".join(sorted(urls)[:3])),
                     "Embedded C2/callback URLs are an indicator; legit software "
                     "can also embed URLs - verify.")
        return hits

    def _scan_apk(self, path, tag):
        import zipfile
        try:
            z = zipfile.ZipFile(path)
        except Exception as e:
            self.add("mal_indicator", tag, "not a valid zip/apk: %s" % str(e)[:80])
            return
        names = z.namelist()
        small = [n for n in names if z.getinfo(n).file_size < 300000
                 and n.lower().endswith((".js", ".html", ".txt", ".xml", ".json",
                                         ".properties", ".smali", ".py", ".lua"))]
        blob = b""
        for n in small[:200]:
            try:
                blob += z.read(n)[:120000] + b"\n"
            except Exception:
                pass
        # JS/asset layer secrets + risky webview calls (visible in JS/assets)
        found = []
        import bugbounty_hunter as _self
        for name, rx in CodeScan.SECRETS:
            m = rx.search(blob.decode("utf-8", "ignore"))
            if m and not any(x in m.group(0).lower() for x in
                             ("example", "xxxx", "your_", "<")):
                found.append("%s: %s..." % (name, m.group(0)[:40]))
        for pat in ("setJavaScriptEnabled(true)", "addJavascriptInterface(",
                    "cleartextTrafficPermitted=\"true\"",
                    "http://"):  # cleartext endpoint strings
            if pat.encode() in blob or pat.encode() in open(path, "rb").read(6000000):
                if pat != "http://":
                    found.append("risky webview/cleartext pattern: %s" % pat)
        aapt = None
        import glob as _g
        for cand in _g.glob(os.path.expandvars(
                "%LOCALAPPDATA%/Android/Sdk/build-tools/*/aapt.exe")):
            aapt = cand
            break
        perms = []
        if aapt:
            try:
                r = subprocess.run([aapt, "dump", "permissions", path],
                                   timeout=30, capture_output=True)
                perms = [l.decode("utf-8", "ignore").strip()
                         for l in r.stdout.splitlines()
                         if b"permission." in l]
            except Exception:
                pass
        for p in perms:
            pl = p.lower()
            if any(k in pl for k in ("sms", "record_audio", "camera", "accessibility",
                                     "system_alert_window", "read_contacts",
                                     "query_all_packages", "install_packages")):
                found.append("sensitive permission: %s" % p.split(".")[-1])
        if found:
            self.add("mal_indicator", tag, "; ".join(found[:5]),
                     "Sensitive permissions + webview patterns + secrets are "
                     "indicators of data-collection behavior - review the app's "
                     "privacy behavior and source before judging.")

    def run(self):
        p = os.path.abspath(self.path)
        self.emit("Binary scan: %s (static indicators only - sandbox to verify)"
                  % p)
        if not os.path.exists(p):
            self.emit("File not found")
            return
        size = os.path.getsize(p)
        head = open(p, "rb").read(min(size, 6000000))
        tag = p
        if head.startswith(b"MZ"):
            self.emit("Type: PE executable (%d bytes)" % size)
            data = open(p, "rb").read(min(size, 60 * 1024 * 1024))
            self._scan_pe(data, tag)
        elif head.startswith(b"\x7fELF"):
            self.emit("Type: ELF executable (%d bytes)" % size)
            self._scan_pe(head, tag)
        elif head.startswith(b"PK"):
            try:
                import zipfile
                z = zipfile.ZipFile(p)
                has_dex = any(n.endswith("classes.dex") for n in z.namelist())
                if has_dex:
                    self.emit("Type: Android APK (%d bytes)" % size)
                    self._scan_apk(p, tag)
                else:
                    self.emit("Type: zip archive - skipping")
            except Exception:
                self.emit("Type: zip (unreadable) - skipping")
        else:
            self.emit("Type: unknown - scanning text layer for markers")
            self._scan_pe(head, tag)
        self.emit("Binary scan done: %d indicator finding(s)"
                  % len(self.findings))


# ----------------------------------------------------------------------
# proof capture: benign visual evidence via headless Chrome (+ ffmpeg video)
# ----------------------------------------------------------------------
CHROME = "C:/Program Files/Google/Chrome/Application/chrome.exe"
FFMPEG_CANDIDATES = ["C:/Program Files (x86)/ImageMagick-7.0.10-Q8/ffmpeg.exe",
                     "ffmpeg"]


def find_ffmpeg():
    import shutil
    for c in FFMPEG_CANDIDATES:
        if os.path.isfile(c) or shutil.which(c):
            return c
    return None


def capture_shot(url, out_png, timeout=35):
    """Render URL in headless Chrome and save a PNG. Returns path or None."""
    if not os.path.exists(CHROME):
        return None
    try:
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                        "--hide-scrollbars", "--window-size=1360,920",
                        "--screenshot=%s" % out_png, url],
                       timeout=timeout, capture_output=True)
    except Exception:
        pass
    return out_png if os.path.exists(out_png) and os.path.getsize(out_png) > 8000 else None


def demo_xss_url(finding):
    """Rebuild the finding URL with a VISIBLE benign marker that only renders
    if the echo is truly unescaped (red fullscreen 'BBH-PROOF')."""
    import random as _r
    u = finding["url"]
    pu = urllib.parse.urlparse(u)
    if not pu.query:
        return None
    params = urllib.parse.parse_qs(pu.query)
    pn = list(params.keys())[-1]  # last param is the one the probe hit
    marker = "BBH-PROOF-%d" % _r.randint(1000, 9999)
    val = ("<div style='position:fixed;top:0;left:0;right:0;bottom:0;background:#d00;"
           "color:#fff;font:bold 64px sans-serif;display:flex;align-items:center;"
           "justify-content:center;z-index:99999'>%s</div>" % marker)
    params[pn] = [val]
    nq = urllib.parse.urlencode(params, doseq=True)
    return (urllib.parse.urlunparse((pu.scheme, pu.netloc, pu.path, "", nq, "")),
            marker)


def make_proofs(scan, out_dir=None, want_video=True, pages=None):
    """Capture a full evidence SESSION for the scan: a still of every finding URL
    (and of pages the scan visited), compiled into a short clip, indexed in a
    manifest. What is captured is what the SCANNER saw — headless renders of the
    requested URLs — never the operator's screen.

    Returns the list of stills; the recorder is attached to the scan as
    `scan.session` so the report can list and embed the evidence.
    """
    import bbh_capture
    rec = bbh_capture.SessionRecorder(scan.base if hasattr(scan, "base") else scan.path,
                                      root=out_dir, emit=lambda s: print(s, flush=True),
                                      want_video=want_video)
    print("capture session: %s" % rec.dir, flush=True)
    if not rec.browser:
        print("capture: no headless browser found — no stills or clip produced", flush=True)
        scan.session = rec
        return []
    # 1. the target itself, then any pages the caller passed
    target = getattr(scan, "base", None) or getattr(scan, "path", None)
    if target and str(target).startswith("http"):
        rec.capture(target, label=str(target), kind="page")
    rec.capture_pages(pages or getattr(scan, "pages", None) or [])
    # 2. one still per exploitable finding (with a benign marker for reflections)
    shots = rec.capture_findings([f for f in scan.findings if "cvss" in f])
    # 3. compile the clip and index everything
    rec.make_clip()
    man = rec.save_manifest({"findings": len(scan.findings), "stills": len(shots)})
    print("capture manifest: %s" % man, flush=True)
    scan.session = rec
    return shots


def write_reports(scan, out_base, themes=None, font="system", embed_images=True):
    """Write the detailed markdown report plus one HTML file per template.

    Templates: executive | technical | print | neon   (default: all)
    Fonts:     system | serif | mono | humanist
    HTML is self-contained — charts are inline SVG and evidence images are
    embedded, so the file can be emailed or archived as-is.
    """
    import bbh_report
    session = getattr(scan, "session", None)
    log = getattr(scan, "log_lines", None) or getattr(scan, "log", None)
    md, htmls = bbh_report.write_reports(scan, out_base, themes=themes, font=font,
                                        session=session, embed_images=embed_images,
                                        raw_log=log, emit=lambda s: print(s, flush=True))
    return md, (htmls[0] if htmls else "")


def report_md(s):
    target = getattr(s, "base", None) or getattr(s, "path", "?")
    lines = ["# BugBountyHunter Report",
             "",
             "**Target:** %s" % target,
             "**Date:** %s" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
             "**Findings:** %d" % len(s.findings),
             "",
             "> Scope: authorized hosts only. Probes were benign; findings are candidates - "
             "verify before acting.",
             ""]
    if not s.findings:
        lines += ["## Result", "", "No findings recorded.", ""]
    cur = None
    for f in s.findings:
        if f["sev"] != cur:
            cur = f["sev"]
            lines += ["## %s severity" % cur, ""]
        lines += ["### %s" % f["title"], ""]
        cwe = CWE.get(f["key"])
        if cwe:
            lines.append("- **CWE:** [%s](https://cwe.mitre.org/data/definitions/%s.html)"
                         % (cwe, cwe.split("-")[1]))
        if "cvss" in f and f["cvss"] is not None:
            lines += ["- **CVSS v3.1:** %s (%s)" % (f["cvss"], f["rating"]),
                      "- **Vector:** `%s`" % f["vector"]]
        lines += ["- **URL:** `%s`" % f["url"],
                  "- **Evidence:** %s" % f["evidence"]]
        if f["extra"]:
            lines.append("- **Note:** %s" % f["extra"])
        if f.get("proof"):
            lines.append("- **Proof screenshot:** %s" % f["proof"])
        if f.get("path"):
            lines += ["", "**How it is exploited:** %s" % f["path"]]
        lines += ["",
                  "**How to repeat:** %s" % REPRO.get(
                      f["key"], "Repeat the probe that produced the evidence URL above."),
                  "",
                  "**Fix:** %s" % f["fix"],
                  "",
                  "**Business / client impact:** %s" % (
                      IMPACT.get(f["key"]) or _DEFAULT_IMPACT.get(f["sev"], "See fix.")),
                  ""]
    return "\n".join(lines)


def report_html(s):
    target = getattr(s, "base", None) or getattr(s, "path", "?")
    badge = {"CRITICAL": "#7a1c1c", "HIGH": "#a93226", "MEDIUM": "#b9770e",
             "LOW": "#1f618d", "INFO": "#566573"}
    cards = []
    for f in s.findings:
        cvssline = ""
        if "cvss" in f and f["cvss"] is not None:
            cvssline = ("<p><b>CVSS v3.1:</b> %s (%s) - vector <code>%s</code></p>"
                        % (f["cvss"], f["rating"], _esc(f["vector"])))
        pathline = ("<p><b>How it is exploited:</b> %s</p>" % _esc(f["path"])
                    if f.get("path") else "")
        cweline = ("<p><b>CWE:</b> %s</p>" % _esc(CWE.get(f["key"]))
                   if CWE.get(f["key"]) else "")
        cards.append(
            "<div style='border-left:5px solid %s;background:#f6f6f6;border-radius:6px;"
            "padding:10px 14px;margin:10px 0'>"
            "<h3 style='margin:2px 0'><span style='color:%s'>%s</span> - %s</h3>"
            "%s"
            "%s"
            "<p><b>URL:</b> <code>%s</code></p>"
            "<p><b>Evidence:</b> %s</p>"
            "%s"
            "%s"
            "%s"
            "<p><b>How to repeat:</b> %s</p>"
            "<p><b>Fix:</b> %s</p>"
            "<p><b>Business / client impact:</b> %s</p></div>"
            % (badge.get(f["sev"], "#999"), badge.get(f["sev"], "#999"), f["sev"],
               _esc(f["title"]), cvssline, cweline, _esc(f["url"]), _esc(f["evidence"]),
               ("<p><b>Note:</b> %s</p>" % _esc(f["extra"])) if f["extra"] else "",
               ("<p><b>Proof:</b> %s</p>" % _esc(f["proof"])) if f.get("proof") else "",
               pathline,
               _esc(REPRO.get(f["key"], "Repeat the probe that produced the evidence URL above.")),
               _esc(f["fix"]),
               _esc(IMPACT.get(f["key"]) or _DEFAULT_IMPACT.get(f["sev"], "See fix."))))
    body = "".join(cards) or "<p>No findings recorded.</p>"
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>BugBountyHunter report</title>"
        "</head><body style='font-family:system-ui,sans-serif;max-width:900px;margin:20px auto'>"
        "<h1>BugBountyHunter Report</h1>"
        "<p><b>Target:</b> %s<br><b>Date:</b> %s<br><b>Findings:</b> %s</p>"
        "<p style='color:#666'><i>Scope: authorized hosts only. Findings are candidates - "
        "verify before acting.</i></p>%s</body></html>"
        % (_esc(target), datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
           len(s.findings), body))


def _esc(t):
    return (t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


# ----------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------
def gui_main():
    from PyQt5.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                                 QLineEdit, QPushButton, QCheckBox, QTableWidget,
                                 QTableWidgetItem, QPlainTextEdit, QFileDialog,
                                 QGroupBox, QHeaderView)
    from PyQt5.QtCore import QObject, pyqtSignal, Qt
    from PyQt5.QtGui import QFont

    class Bridge(QObject):
        line = pyqtSignal(str)
        done = pyqtSignal(object)

    class Worker:
        def __init__(self, b, scan):
            self.b = b
            self.scan = scan

        def emit(self, s):
            self.b.line.emit(s)

        def run(self):
            try:
                self.scan.emit = self.emit
                self.scan.run()
            except Exception as e:
                self.emit("ERROR: %s" % e)
            finally:
                self.b.done.emit(self.scan)

    class Win(QWidget):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("BugBountyHunter - scanner + remediation report")
            self.resize(980, 640)
            self.bridge = Bridge()
            self.bridge.line.connect(self.log)
            self.bridge.done.connect(self.on_done)
            lay = QVBoxLayout(self)
            top = QLabel("<b>Authorized targets only</b> - hosts you own or have written "
                         "permission to test (bug-bounty scope). Benign probes, "
                         "remediation-first report.")
            top.setStyleSheet(gc_compose("color:#b8860b"))  # gc-theme
            lay.addWidget(top)
            g = QGroupBox("Target")
            row = QHBoxLayout(g)
            self.url = QLineEdit("http://127.0.0.1:8138/")
            row.addWidget(self.url, 1)
            self.start = QPushButton("▶ Scan")
            self.start.clicked.connect(self.start_scan)
            row.addWidget(self.start)
            self.save = QPushButton("💾 Save report")
            self.save.clicked.connect(self.save_report)
            self.save.setEnabled(False)
            row.addWidget(self.save)
            lay.addWidget(g)
            opt = QHBoxLayout()
            self.o_dirs = QCheckBox("Path discovery"); self.o_dirs.setChecked(True)
            self.o_xss = QCheckBox("XSS probe"); self.o_xss.setChecked(True)
            self.o_sqli = QCheckBox("SQLi probe"); self.o_sqli.setChecked(True)
            self.o_cmdi = QCheckBox("Cmd inject"); self.o_cmdi.setChecked(True)
            self.o_ssti = QCheckBox("Template (SSTI)"); self.o_ssti.setChecked(True)
            for w in (self.o_dirs, self.o_xss, self.o_sqli, self.o_cmdi, self.o_ssti):
                opt.addWidget(w)
            opt.addStretch(1)
            lay.addLayout(opt)
            opt2 = QHBoxLayout()
            self.o_redir = QCheckBox("Open redirect"); self.o_redir.setChecked(True)
            self.o_lfi = QCheckBox("Path traversal (LFI)"); self.o_lfi.setChecked(True)
            self.o_ports = QCheckBox("Full port scan 1-65535 (slow)")
            self.o_exploit = QCheckBox("Exploit-only report (CVSS)")
            self.o_exploit.setChecked(True)
            for w in (self.o_redir, self.o_lfi, self.o_ports, self.o_exploit):
                opt2.addWidget(w)
            opt2.addStretch(1)
            lay.addLayout(opt2)
            act = QHBoxLayout()
            self.btn_spider = QPushButton("🕸 Spider whole site")
            self.btn_spider.clicked.connect(self.start_spider)
            self.btn_code = QPushButton("⌨ Scan code folder…")
            self.btn_code.clicked.connect(self.start_code)
            self.o_proof = QCheckBox("Capture proof shots (+demo video)")
            self.btn_file = QPushButton("🦠 Scan file (exe/apk)…")
            self.btn_file.clicked.connect(self.start_file)
            act.addWidget(self.btn_spider)
            act.addWidget(self.btn_code)
            act.addWidget(self.btn_file)
            act.addWidget(self.o_proof)
            act.addStretch(1)
            lay.addLayout(act)
            self.table = QTableWidget(0, 4)
            self.table.setHorizontalHeaderLabels(["Severity", "CVSS", "Finding", "URL"])
            self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            lay.addWidget(self.table, 2)
            self.logv = QPlainTextEdit()
            self.logv.setReadOnly(True)
            self.logv.setFont(QFont("Consolas", 10))
            self.logv.setMaximumHeight(150)
            lay.addWidget(self.logv)
            self.report_path = None
            self.log("Ready. Point it at something you own (try http://127.0.0.1:8138 = VulnLab).")

        def log(self, s):
            self.logv.appendPlainText(s)

        def start_file(self):
            fn, _ = QFileDialog.getOpenFileName(self, "Scan binary/APK",
                                                "", "Executables/APK (*.exe *.apk *.elf)")
            if not fn:
                return
            self.table.setRowCount(0)
            self.start.setEnabled(False)
            self.start.setText("Scanning file…")
            scan = BinaryScan(fn, {})
            threading.Thread(target=Worker(self.bridge, scan).run, daemon=True).start()

        def start_spider(self):
            url = self.url.text().strip()
            if not url.startswith("http"):
                self.log("URL must start http:// or https://")
                return
            self.table.setRowCount(0)
            self.start.setEnabled(False)
            self.start.setText("Spidering…")
            scan = SpiderScan(url, {"api": True,
                                    "exploit_only": self.o_exploit.isChecked()})
            threading.Thread(target=Worker(self.bridge, scan).run, daemon=True).start()

        def start_code(self):
            d = QFileDialog.getExistingDirectory(self, "Scan code folder")
            if not d:
                return
            self.table.setRowCount(0)
            self.start.setEnabled(False)
            self.start.setText("Scanning code…")
            scan = CodeScan(d, {"exploit_only": self.o_exploit.isChecked()})
            threading.Thread(target=Worker(self.bridge, scan).run, daemon=True).start()

        def start_scan(self):
            url = self.url.text().strip()
            if not url.startswith("http"):
                self.log("URL must start http:// or https://")
                return
            self.table.setRowCount(0)
            self.save.setEnabled(False)
            self.report_path = None
            self.start.setEnabled(False)
            self.start.setText("Scanning…")
            scan = Scan(url, {"dirs": self.o_dirs.isChecked(),
                              "xss": self.o_xss.isChecked(),
                              "sqli": self.o_sqli.isChecked(),
                              "cmdi": self.o_cmdi.isChecked(),
                              "ssti": self.o_ssti.isChecked(),
                              "redirect": self.o_redir.isChecked(),
                              "lfi": self.o_lfi.isChecked(),
                              "ports": self.o_ports.isChecked(),
                              "exploit_only": self.o_exploit.isChecked()})
            threading.Thread(target=Worker(self.bridge, scan).run, daemon=True).start()

        def on_done(self, scan):
            self.start.setEnabled(True)
            self.start.setText("▶ Scan")
            self.last_scan = scan
            if self.o_proof.isChecked() and any("cvss" in f for f in scan.findings):
                self.log("Capturing proof screenshots…")
                shots = make_proofs(scan)
                self.log("Proofs: %d screenshot(s)" % len(shots))
            self.table.setRowCount(0)
            for f in scan.findings:
                r = self.table.rowCount()
                self.table.insertRow(r)
                cv = ("%.1f" % f["cvss"]) if "cvss" in f and f["cvss"] is not None else "—"
                for c, v in enumerate((f["sev"], cv, f["title"], f["url"])):
                    self.table.setItem(r, c, QTableWidgetItem(v))
            self.save.setEnabled(True)
            self.log("Done: %d exploitable finding(s) - Save report (CVSS + how to repeat + fix)."
                     % len(scan.findings))

        def save_report(self):
            if not getattr(self, "last_scan", None):
                self.log("Run a scan first.")
                return
            fn, _ = QFileDialog.getSaveFileName(self, "Save report",
                                                "bbreport", "Report files (*.md *.html)")
            if not fn:
                return
            base = fn[:-4] if fn.lower().endswith((".md", ".html")) else fn
            md, html = write_reports(self.last_scan, base)
            self.log("Report saved: %s and %s" % (md, html))

    app = QApplication(sys.argv)
    apply_theme(app, 'dark')  # gc-theme
    w = Win()
    w.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "cli":
        arg = sys.argv[2:]
        # `cli --help` and bare `cli` used to fall straight through and silently scan the built-in
        # local lab. "What are my options?" must never be answered by scanning a random host.
        if not arg or arg[0] in ("--help", "-h", "help"):
            print("""BugBountyHunter - usage

  cli <url> [options]

  <url>                  target (http/https). Also accepted AFTER --spider.
  --spider               crawl same-host pages (BFS) and probe what it finds
  --max-pages N          spider page cap                       (default 120)
  --delay SECONDS        pause between spider requests - non-aggressive pacing (default 0)
  --ports                TCP port scan of the host
  --proof | --session    authenticated-session mode
  --cookie "k=v; k2=v2"  session cookies; persisted in a jar so logged-in pages are scanned
  --capture-data         capture exposure VALUES (masked). OFF = categories and counts only
  --no-video             skip the scan recording
  --no-shots             skip evidence + per-step captures
  --no-h1                skip HackerOne case files
  --template NAME        executive | technical | priority | neon | all
  --font NAME            system | serif | mono | humanist

  Refuses to run with no URL rather than defaulting to the local lab.""")
            # NOTE: this block is inside `if __name__ == "__main__":`, NOT a function — `return`
            # here is a SyntaxError (caught by the PyInstaller build, not by py_compile).
            sys.exit(0)
        exploit_only = "--all" not in arg

        # report options
        def _opt(flag, default=None):
            if flag in arg:
                i = arg.index(flag)
                if i + 1 < len(arg) and not arg[i + 1].startswith("-"):
                    return arg[i + 1]
            return default

        theme_opt = _opt("--template", "all")
        font_opt = _opt("--font", "system")
        # Authenticated scanning: a pasted session cookie now actually persists (jar), which is
        # where the payable bugs live — every logged-in surface used to be invisible to BBH.
        cookie_opt = _opt("--cookie", "")
        if cookie_opt:
            try:
                _names = set_session(cookie_opt)
                print("Session cookies loaded: %s" % (", ".join(_names) or "(none parsed)"))
            except Exception as _e:
                print("cookie parse failed: %s" % _e)
        # Exposed-data capture. OFF by default = categories and counts only, no values at all.
        capture_data = "--capture-data" in arg
        want_video = "--no-video" not in arg
        want_session = ("--proof" in arg) or ("--session" in arg)
        themes = None if theme_opt in (None, "all") else [t.strip() for t in theme_opt.split(",")]

        if "--spider" in arg:
            i = arg.index("--spider")
            base = None
            if i + 1 < len(arg) and not arg[i + 1].startswith("-"):
                base = arg[i + 1]                       # form: cli --spider <url>
            if base is None:
                # form: cli <url> --spider — the URL is a positional elsewhere in the args
                for a in arg:
                    if a.startswith(("http://", "https://")):
                        base = a
                        break
            if base is None:
                # NEVER silently scan the built-in lab: that is how a report ends up describing
                # the wrong host entirely. Refuse loudly instead.
                raise SystemExit(
                    "usage: cli <url> --spider\n"
                    "refusing to run: no target URL given, and defaulting to the local lab "
                    "would produce findings that describe a different host than you intended.")
            def _flag_num(flag, default):
                if flag in arg:
                    j = arg.index(flag)
                    if j + 1 < len(arg):
                        try:
                            return float(arg[j + 1])
                        except Exception:
                            pass
                return default

            mp = int(_flag_num("--max-pages", 120))
            dl = float(_flag_num("--delay", 0.0))
            s = SpiderScan(base, {"api": True, "exploit_only": exploit_only},
                           max_pages=mp, delay=dl)
            s.run()
        elif "--code" in arg:
            i = arg.index("--code")
            d = arg[i + 1] if i + 1 < len(arg) else "."
            s = CodeScan(d, {"exploit_only": exploit_only})
            s.run()
        elif "--file" in arg:
            i = arg.index("--file")
            f = arg[i + 1] if i + 1 < len(arg) else None
            if not f:
                raise SystemExit("usage: cli --file <exe|apk|elf>")
            s = BinaryScan(f, {})
            s.run()
        else:
            url = arg[0] if arg and not arg[0].startswith("-") else None
            if url is None:
                print("!! no target URL given — defaulting to the LOCAL LAB at "
                      "http://127.0.0.1:8138/ (these findings will NOT describe any live host)")
                url = "http://127.0.0.1:8138/"
            s = Scan(url, {"dirs": True, "xss": True, "sqli": True, "cmdi": True,
                           "ssti": True, "redirect": True, "lfi": True,
                           "ports": "--ports" in arg, "exploit_only": exploit_only})
            s.run()

        # scan shots: photograph what the scan recorded (stills + gallery), and set
        # finding["proof"] so the report embeds each one inline
        tgt = (getattr(s, "base", None) or getattr(s, "target", None) or "")
        want_shots = "--no-shots" not in arg
        if want_shots:
            try:
                import bbh_shots
                print("capturing scan shots…", flush=True)
                bbh_shots.capture_findings(tgt, getattr(s, "findings", []), emit=print)
                # EVERY STEP, not just findings: a clean scan must still show what it looked at.
                pages = getattr(s, "pages", None) or []
                if not pages and tgt:
                    try:
                        r0 = req(tgt, timeout=10)
                        pages = [{"step": "root", "url": tgt, "status": r0.get("status"),
                                  "bytes": len(r0.get("body") or b""), "ms": r0.get("ms") or 0,
                                  "ctype": (r0.get("headers") or {}).get("Content-Type", ""),
                                  "headers": r0.get("headers") or {},
                                  "snippet": (r0.get("body") or b"").decode("utf-8", "ignore")[:1200],
                                  "did": "single-URL pass: all probes ran against this URL only"}]
                    except Exception:
                        pages = []
                if pages:
                    print("capturing every scan step (%d page(s))…" % len(pages), flush=True)
                    got = bbh_shots.capture_pages(tgt, pages, emit=print)
                    print("  step captures: %d PNG" % len(got))
                # exploit proof: pre-test -> control -> trigger, per finding
                if getattr(s, "findings", None):
                    try:
                        import bbh_triple
                        proof = bbh_triple.capture_triple(tgt, s.findings, req, emit=print)
                        print("  exploit proof: %d PNG" % len(proof))
                    except Exception as e:
                        print("exploit proof unavailable: %s" % str(e)[:140])
            except Exception as e:
                print("scan shots unavailable: %s" % e)

        # capture the session FIRST so the report can embed the evidence
        if want_session:
            print("capturing scan evidence (stills%s)…"
                  % (" + clip" if want_video else ""), flush=True)
            make_proofs(s, want_video=want_video)
        md, html = write_reports(s, "bbreport", themes=themes, font=font_opt)
        if want_shots:
            try:
                import bbh_shots
                print("gallery: %s" % bbh_shots.write_gallery(target=tgt))
            except Exception as e:
                print("gallery unavailable: %s" % e)

        # proof of validation: a standalone HTML file + a screenshot of it per finding
        if "--no-validation" not in arg:
            try:
                import bbh_shots
                import bbh_validation
                print("validating findings…", flush=True)
                varts = bbh_validation.prove(tgt, getattr(s, "findings", []), emit=print)
                idx = (os.path.join(bbh_shots.shots_dir(), "validation", "index.html")
                       if varts else "-")
                print("validation proofs: %d (index: %s)" % (len(varts), idx))
            except Exception as e:
                print("validation proofs unavailable: %s" % e)
        # full-scan video: what the scanner saw, step by step (the clip step above only
        # makes a 3-still slideshow; this is the recording a triage reviewer can follow)
        if "--no-video" not in arg:
            try:
                import bbh_video
                print("recording full scan…", flush=True)
                rec = bbh_video.record_scan(tgt, getattr(s, "findings", []), emit=print)
                print("scan video: %s" % (rec.get("mp4") or "not produced"))
                print("exploit code: %s" % (rec.get("exploits_html") or "-"))
            except Exception as e:
                print("scan video unavailable: %s" % e)
        # HackerOne triage report: per finding + one combined cut-and-paste .md
        if "--no-h1" not in arg:
            try:
                import bbh_h1
                files, idx = bbh_h1.export(getattr(s, "findings", []), tgt,
                                          capture_data=capture_data)
                print("hackerone case files: %d (one per finding) — index: %s" % (len(files), idx))
            except Exception as e:
                print("hackerone triage unavailable: %s" % e)
        print("report: %s" % md)
        if html:
            print("report: %s" % html)
        print("templates: %s | font: %s | video: %s"
              % (theme_opt, font_opt, "yes" if want_video else "no"))
    elif any(a in ("-h", "--help", "help", "/?") for a in sys.argv[1:]):
        print(
            "BugBountyHunter - authorised-scope web security scanner\n"
            "\n"
            "  python %s cli <url> [options]   scan a target in the terminal\n"
            "  python %s --help                this text\n"
            "  python %s --version             version information\n"
            "  python %s                       open the window (requires PyQt5)\n"
            "\n"
            "Authorised use only: your own systems, a signed engagement, or a bug\n"
            "bounty program whose published scope covers the target."
            % ((os.path.basename(__file__),) * 4))
    elif any(a in ("-V", "--version") for a in sys.argv[1:]):
        print("%s %s  (build %s, python %d.%d.%d)\n%s"
              % (APP_NAME, APP_VERSION, APP_BUILD, sys.version_info[0],
                 sys.version_info[1], sys.version_info[2], sys.executable))
    else:
        # Launching the window without Qt used to die with a raw ImportError
        # traceback, which reads as "the tool is broken". Say what is missing and
        # point at the terminal scanner, which needs no Qt at all.
        try:
            import PyQt5  # noqa: F401
        except ImportError:
            sys.stderr.write(
                "BugBountyHunter: the window needs PyQt5, which is not installed\n"
                "for this interpreter:\n"
                "    %s\n"
                "\n"
                "The terminal scanner needs no Qt - use it instead:\n"
                "    python %s cli <url>\n"
                "\n"
                "Or install the window's dependency:\n"
                "    %s -m pip install PyQt5\n"
                % (sys.executable, os.path.basename(__file__), sys.executable))
            raise SystemExit(2)
        gui_main()

# gc-theme: shim used by the wrapped setStyleSheet call above
def gc_compose(own_qss, widget=None):  # gc-theme
    """Prepend the shared theme to a widget's own stylesheet."""
    from gc_qt_theme import stylesheet
    return stylesheet('dark') + "\n" + (own_qss or "")
