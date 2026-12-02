# BugBountyHunter - User's Manual

BugBountyHunter scans a web target you point it at, detects common
weaknesses with benign probes, and writes a report that says what is
vulnerable and exactly how to fix it.

> **THE ONE RULE (it is also the money rule):** scan ONLY hosts you own or
> that a bug bounty program has explicitly put in scope. Bug bounty
> programs pay you for findings *because* they authorized the testing.
> Scanning anything else is not "ethical hacking" - it is just hacking,
> it is a crime (CFAA in the US), and it will get you sued, arrested,
> and banned from every platform. Every bug bounty career starts and
> ends with reading the scope.

---

## 1. What it does

| Check | What it detects | Severity when found |
|---|---|---|
| Security headers | missing CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, COOP | LOW-MED |
| Cookie flags | cookies without Secure / HttpOnly / SameSite | MED |
| CORS | server reflects any Origin (e.g. evil.example) | HIGH |
| TLS | cert expiring <30 / <90 days, old protocol | HIGH/LOW |
| HTTP redirect | plain HTTP does not redirect to HTTPS | MED |
| Path discovery | 45 common sensitive paths respond (admin, .env, .git, config...) | MED |
| XSS probe | input echoed back UNESCAPED (marker contains `<"">` so only true raw echoes match) | HIGH candidate |
| SQLi probe | SQL engine error leaked after a lone single-quote | HIGH candidate |
| Fingerprint | Server header, X-Powered-By, detected stack | INFO/LOW |

All probes are benign: header reads, plain GETs, one harmless quote, a
non-executing reflection marker. It does NOT exploit anything. Findings
are candidates - a human confirms impact before any report is sent.

## 2. Install

- **Windows exe:** `BugBountyHunter.exe` - double-click, no install.
- **From source:** `python bugbounty_hunter.py` (needs PyQt5 for the GUI;
  the CLI works with the standard library only).

## 3. Using the GUI

1. **Target** - full URL, e.g. `https://example.com` or
   `http://127.0.0.1:8138/sqli?q=alice`. Include the port if non-standard.
2. **Options** - tick what to run:
   - *Path discovery*: 45 common sensitive paths. Loud-ish (45 requests);
     useful for finding admin panels, backups, .git leaks.
   - *XSS reflection probe*: sends a marker to up to 8 parameters and
     checks for a raw (unescaped) echo. Only true unescaped echoes match.
   - *SQLi error probe*: sends a lone single quote to parameters and looks
     for leaked database error signatures.
3. **Scan** - watch the log; results stream into the table, severity-sorted.
4. **Save report** - writes `name.md` AND `name.html`. Each finding shows:
   severity, URL, evidence, notes, and a concrete **How to fix**.

## 4. Command line

```bash
python bugbounty_hunter.py cli "http://127.0.0.1:8080/"
# writes bbreport.md + bbreport.html in the current folder
```

## 5. Reading a report

Findings are grouped by severity. For each one ask three questions:

1. **Is it real?** - Path discovery false-positives on SPAs that return
   200 for everything. A header finding is real but usually low impact.
   The HIGH candidates (XSS/SQLi) MUST be confirmed by hand before you
   claim them.
2. **What is the impact?** - "Missing CSP" alone pays nothing. "XSS that
   steals an admin session" pays. Impact = what an attacker could DO.
3. **How do I verify?** - replicate the evidence yourself, then (on an
   authorized target only) prove impact safely: e.g. for reflected XSS,
   show a benign `alert(document.domain)` in a sandboxed context or a
   screenshot of script execution - never test destructive payloads.

## 6. Making money with it - the honest playbook

Bug bounty is a real income path, but treat this tool as your *hygiene
scanner and report starter*, not the money printer. Here is how the
industry actually works:

### 6.1 Where the money is
- **HackerOne / Bugcrowd** - big programs; some pay per valid report
  ($50-$10k+), many are "VDP" (vulnerability disclosure = recognition,
  no cash). Filter programs by "bounty: paid".
- **Intigriti / YesWeHack** - European, many paid programs.
- **Private invites** come after a track record of good reports.

### 6.2 Scope discipline (non-negotiable)
- Read the program's **scope** (in-scope domains, out-of-scope list,
  rules) BEFORE touching a target. Bookmark it.
- Never scan beyond scope. Never test things like rate limits, DoS,
  social engineering, or physical access unless explicitly allowed.
- Stay inside the allowed testing types (usually: no automated *heavy*
  scanning on production without permission; this tool's 45-request path
  check is usually fine, but if a program says "no automated scanning",
  use manual checks only).

### 6.3 What actually pays
In rough order of value (high to low):

1. **Broken access control / IDOR** - "I can read/change other users'
   data by changing an id" - the most common real bug, often pays well.
2. **Auth flaws** - password reset bugs, session issues, 2FA bypass.
3. **Stored XSS with real impact** - e.g. runs in an admin context,
   session theft, account takeover chain.
4. **SQL injection / RCE / SSRF** - rare but high paying.
5. **Reflected XSS** - pays little these days unless high-traffic or
   impactful (no CSP, on the login page, etc.).
6. **Header findings (CSP, cookies, CORS reflection)** - CORS reflection
   with credentials can pay; "missing CSP" alone usually does not.

### 6.4 A realistic workflow with this tool
1. Pick a paid program in scope. Read the scope and rules (20 min).
2. Manual recon on the in-scope asset: subdomains (crt.sh, sublist3r),
   tech stack, login areas, API endpoints, old features.
3. Run BugBountyHunter on each interesting URL - treat it as a checklist
   for low-hanging fruit and hygiene issues.
4. **Do the human work the scanner cannot**: click through the app,
   watch requests in Burp Suite, hunt IDOR by changing IDs, test every
   input for reflection/behavior, look at JS files for API secrets,
   check every "forgot password" flow.
5. For each confirmed issue write a report: **Title (with impact),
   summary, steps to reproduce, screenshots, impact, suggested fix**.
6. Submit. Wait. Respond politely to triage questions. Do not argue
   over duplicates or severity - just re-report clearly once.

### 6.5 Skills to build alongside (free)
- **PortSwigger Web Security Academy** (free, the best structured labs
  for every bug class) - complete it before anything else.
- Practice on **your own VulnLab** and other local labs.
- OWASP Top 10 (2021) - know all ten and how to test each.
- Learn **Burp Suite Community** (free) - proxy + repeater + intruder
  basics are the real daily toolkit.
- Read write-ups from the program you target (many researchers publish).
- HTTP, cookies, CORS, same-origin policy - master these fundamentals
  and every class of bug becomes clearer.

### 6.6 Expectation setting
- Most beginners spend months before a first paid bounty. A valid
  low-severity report may pay $50-$500; the famous $10k+ findings come
  from deep, patient work on high-value targets.
- Public VDP reports build your reputation even when unpaid.
- Quality beats volume: one clear, verified, well-written HIGH beats
  ten copy-pasted header findings (and triagers remember good reports).

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "URL must start http:// or https://" | add the scheme |
| Scan finds nothing on a site that loads in a browser | root 200-for-everything SPA? run path discovery against the API host instead; verify with manual requests |
| XSS probe fires on everything | server echoes all input (rare) - confirm context manually |
| Report says "candidate" a lot | that is by design - scanners flag, humans confirm |
| Exe won't start | Windows SmartScreen: More info > Run anyway (self-built exe) |

## 8. Legal reminder (read twice)

Authorized + in-scope = ethical hacking = bug bounty = money.
Anything else = unauthorized access = felony in the US (CFAA) and
equivalent laws worldwide, regardless of intent or "no damage" claims.
When in doubt, do not scan. The tool prints this too - it means it.

*Author: Maxwell Powers (pen name) - original tool, 2026.*
