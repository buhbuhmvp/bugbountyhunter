# Missing X-Frame-Options (clickjacking) (CWE-CWE-1021)

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Missing X-Frame-Options (clickjacking) (CWE-CWE-1021) |
| **Weakness** | CWE-1021 |
| **Severity** | Medium |
| **CVSS v3.1** | not scored |
| **Affected asset** | http://127.0.0.1:8138 |
| **Description** | Missing X-Frame-Options (clickjacking) was identified on http://127.0.0.1:8138. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138`<br>2. Observe the response/inspection result described in the Proof of Concept.<br>3. The scanner recorded: `no X-Frame-Options (and no CSP frame-ancestors)` |
| **Proof of Concept** | Payload: <br><br>Evidence recorded by the scanner:<br>no X-Frame-Options (and no CSP frame-ancestors) |
| **Impact** | Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix. |
| **Remediation** | Send `X-Frame-Options: DENY` (or SAMEORIGIN if you must embed). CSP frame-ancestors is the modern replacement; use both during migration. |
| **References** | https://cwe.mitre.org/data/definitions/CWE-1021.html |

## Description

Missing X-Frame-Options (clickjacking) was identified on http://127.0.0.1:8138.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138`
2. Observe the response/inspection result described in the Proof of Concept.
3. The scanner recorded: `no X-Frame-Options (and no CSP frame-ancestors)`

## Proof of Concept

Payload: 

Evidence recorded by the scanner:
no X-Frame-Options (and no CSP frame-ancestors)

## Impact

Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix.

## Remediation

Send `X-Frame-Options: DENY` (or SAMEORIGIN if you must embed). CSP frame-ancestors is the modern replacement; use both during migration.

## References

https://cwe.mitre.org/data/definitions/CWE-1021.html

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `E:\Projects\BugBountyHunter\Screenshots\validation\02_xfo.html` | 4 KB |
| Validation proof (PNG) | `E:\Projects\BugBountyHunter\Screenshots\validation\02_xfo.png` | 73 KB |
| Full-scan video (proof of verification) | `E:\Projects\BugBountyHunter\Screenshots\video\scan_20260912_105818.mp4` | 648 KB |
| Exploit-code HTML | `E:\Projects\BugBountyHunter\Screenshots\video\20260912_105818_exploits.html` | 3 KB |

_Attach the video and the screenshots — a triage reviewer verifies the reproduction themselves._

_Generated 2026-09-12 16:41 by BugBountyHunter bbh_h1 (finding #2, confidence: scanner signal)._