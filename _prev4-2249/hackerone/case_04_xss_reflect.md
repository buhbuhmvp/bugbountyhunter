# User input reflected unescaped (possible XSS) (CWE-CWE-79)

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | User input reflected unescaped (possible XSS) (CWE-CWE-79) |
| **Weakness** | CWE-79 |
| **Severity** | Medium |
| **CVSS v3.1** | 5.4 — CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N |
| **Affected asset** | http://127.0.0.1:8138/xss?name=bphzx2088%3C%22%22%3E |
| **Description** | User input reflected unescaped (possible XSS) was identified on http://127.0.0.1:8138/xss?name=bphzx2088%3C%22%22%3E. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138/xss?name=bphzx2088%3C%22%22%3E`<br>2. Observe the response/inspection result described in the Proof of Concept.<br>3. The scanner recorded: `xss probe matched on parameter name` |
| **Proof of Concept** | Payload: <br><br>Evidence recorded by the scanner:<br>xss probe matched on parameter name |
| **Impact** | Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix. |
| **Remediation** | Output-encode all dynamic content in the right context (HTML-escape text, attribute-encode, URL-encode, JSON-encode). Use your framework's autoescaping; never build HTML by string concatenation. |
| **References** | https://cwe.mitre.org/data/definitions/CWE-79.html |

## Description

User input reflected unescaped (possible XSS) was identified on http://127.0.0.1:8138/xss?name=bphzx2088%3C%22%22%3E.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138/xss?name=bphzx2088%3C%22%22%3E`
2. Observe the response/inspection result described in the Proof of Concept.
3. The scanner recorded: `xss probe matched on parameter name`

## Proof of Concept

Payload: 

Evidence recorded by the scanner:
xss probe matched on parameter name

## Impact

Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix.

## Remediation

Output-encode all dynamic content in the right context (HTML-escape text, attribute-encode, URL-encode, JSON-encode). Use your framework's autoescaping; never build HTML by string concatenation.

## References

https://cwe.mitre.org/data/definitions/CWE-79.html

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `E:\Projects\BugBountyHunter\Screenshots\validation\04_xss_reflect.html` | 5 KB |
| Validation proof (PNG) | `E:\Projects\BugBountyHunter\Screenshots\validation\04_xss_reflect.png` | 82 KB |
| Full-scan video (proof of verification) | `E:\Projects\BugBountyHunter\Screenshots\video\scan_20260912_224816.mp4` | 425 KB |
| Exploit-code HTML | `E:\Projects\BugBountyHunter\Screenshots\video\20260912_224816_exploits.html` | 2 KB |

_Attach the video and the screenshots — a triage reviewer verifies the reproduction themselves._

_Generated 2026-09-12 22:48 by BugBountyHunter bbh_h1 (finding #4, confidence: Medium)._