# Missing X-Content-Type-Options (CWE-CWE-693)

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Missing X-Content-Type-Options (CWE-CWE-693) |
| **Weakness** | CWE-693 |
| **Severity** | Low |
| **CVSS v3.1** | not scored |
| **Affected asset** | http://127.0.0.1:8138 |
| **Description** | Missing X-Content-Type-Options was identified on http://127.0.0.1:8138. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138`<br>2. Observe the response/inspection result described in the Proof of Concept.<br>3. The scanner recorded: `no X-Content-Type-Options` |
| **Proof of Concept** | Payload: <br><br>Evidence recorded by the scanner:<br>no X-Content-Type-Options |
| **Impact** | Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix. |
| **Remediation** | Send `X-Content-Type-Options: nosniff` so browsers do not MIME-sniff responses (blocks a class of stored-XSS/upload tricks). |
| **References** | https://cwe.mitre.org/data/definitions/CWE-693.html |

## Description

Missing X-Content-Type-Options was identified on http://127.0.0.1:8138.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138`
2. Observe the response/inspection result described in the Proof of Concept.
3. The scanner recorded: `no X-Content-Type-Options`

## Proof of Concept

Payload: 

Evidence recorded by the scanner:
no X-Content-Type-Options

## Impact

Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix.

## Remediation

Send `X-Content-Type-Options: nosniff` so browsers do not MIME-sniff responses (blocks a class of stored-XSS/upload tricks).

## References

https://cwe.mitre.org/data/definitions/CWE-693.html

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `E:\Projects\BugBountyHunter\Screenshots\validation\03_nosniff.html` | 4 KB |
| Validation proof (PNG) | `E:\Projects\BugBountyHunter\Screenshots\validation\03_nosniff.png` | 72 KB |
| Full-scan video (proof of verification) | `E:\Projects\BugBountyHunter\Screenshots\video\scan_20260912_105818.mp4` | 648 KB |
| Exploit-code HTML | `E:\Projects\BugBountyHunter\Screenshots\video\20260912_105818_exploits.html` | 3 KB |

_Attach the video and the screenshots — a triage reviewer verifies the reproduction themselves._

---

**DO NOT SUBMIT YET:** this finding is a scanner SIGNAL (LOW) that was not reproduced by hand — reproduce it, capture the video/screenshot, then submit.

_Generated 2026-09-12 16:41 by BugBountyHunter bbh_h1 (finding #3, confidence: scanner signal)._