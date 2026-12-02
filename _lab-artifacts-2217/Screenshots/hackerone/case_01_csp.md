# Missing Content-Security-Policy (CWE-CWE-693)

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Missing Content-Security-Policy (CWE-CWE-693) |
| **Weakness** | CWE-693 |
| **Severity** | Medium |
| **CVSS v3.1** | not scored |
| **Affected asset** | http://127.0.0.1:8138 |
| **Description** | Missing Content-Security-Policy was identified on http://127.0.0.1:8138. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138`<br>2. Observe the response/inspection result described in the Proof of Concept.<br>3. The scanner recorded: `no Content-Security-Policy header` |
| **Proof of Concept** | Payload: <br><br>Evidence recorded by the scanner:<br>no Content-Security-Policy header |
| **Impact** | Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix. |
| **Remediation** | Send a Content-Security-Policy header, e.g. `default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'`. Start strict and relax only what breaks, never script-src 'unsafe-inline'. |
| **References** | https://cwe.mitre.org/data/definitions/CWE-693.html |

## Description

Missing Content-Security-Policy was identified on http://127.0.0.1:8138.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138`
2. Observe the response/inspection result described in the Proof of Concept.
3. The scanner recorded: `no Content-Security-Policy header`

## Proof of Concept

Payload: 

Evidence recorded by the scanner:
no Content-Security-Policy header

## Impact

Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix.

## Remediation

Send a Content-Security-Policy header, e.g. `default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'`. Start strict and relax only what breaks, never script-src 'unsafe-inline'.

## References

https://cwe.mitre.org/data/definitions/CWE-693.html

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `E:\Projects\BugBountyHunter\Screenshots\validation\01_csp.html` | 4 KB |
| Validation proof (PNG) | `E:\Projects\BugBountyHunter\Screenshots\validation\01_csp.png` | 72 KB |
| Full-scan video (proof of verification) | `E:\Projects\BugBountyHunter\Screenshots\video\scan_20260912_105818.mp4` | 648 KB |
| Exploit-code HTML | `E:\Projects\BugBountyHunter\Screenshots\video\20260912_105818_exploits.html` | 3 KB |

_Attach the video and the screenshots — a triage reviewer verifies the reproduction themselves._

_Generated 2026-09-12 16:41 by BugBountyHunter bbh_h1 (finding #1, confidence: scanner signal)._