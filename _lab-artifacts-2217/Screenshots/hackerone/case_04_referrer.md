# Missing Referrer-Policy (CWE-CWE-200)

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Missing Referrer-Policy (CWE-CWE-200) |
| **Weakness** | CWE-200 |
| **Severity** | Low |
| **CVSS v3.1** | not scored |
| **Affected asset** | http://127.0.0.1:8138 |
| **Description** | Missing Referrer-Policy was identified on http://127.0.0.1:8138. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138`<br>2. Observe the response/inspection result described in the Proof of Concept.<br>3. The scanner recorded: `no Referrer-Policy` |
| **Proof of Concept** | Payload: <br><br>Evidence recorded by the scanner:<br>no Referrer-Policy |
| **Impact** | Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix. |
| **Remediation** | Send `Referrer-Policy: strict-origin-when-cross-origin` to stop leaking full URLs in the Referer header. |
| **References** | https://cwe.mitre.org/data/definitions/CWE-200.html |

## Description

Missing Referrer-Policy was identified on http://127.0.0.1:8138.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138`
2. Observe the response/inspection result described in the Proof of Concept.
3. The scanner recorded: `no Referrer-Policy`

## Proof of Concept

Payload: 

Evidence recorded by the scanner:
no Referrer-Policy

## Impact

Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix.

## Remediation

Send `Referrer-Policy: strict-origin-when-cross-origin` to stop leaking full URLs in the Referer header.

## References

https://cwe.mitre.org/data/definitions/CWE-200.html

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `E:\Projects\BugBountyHunter\Screenshots\validation\04_referrer.html` | 4 KB |
| Validation proof (PNG) | `E:\Projects\BugBountyHunter\Screenshots\validation\04_referrer.png` | 72 KB |
| Full-scan video (proof of verification) | `E:\Projects\BugBountyHunter\Screenshots\video\scan_20260912_105818.mp4` | 648 KB |
| Exploit-code HTML | `E:\Projects\BugBountyHunter\Screenshots\video\20260912_105818_exploits.html` | 3 KB |

_Attach the video and the screenshots — a triage reviewer verifies the reproduction themselves._

---

**DO NOT SUBMIT YET:** this finding is a scanner SIGNAL (LOW) that was not reproduced by hand — reproduce it, capture the video/screenshot, then submit.

_Generated 2026-09-12 16:41 by BugBountyHunter bbh_h1 (finding #4, confidence: scanner signal)._