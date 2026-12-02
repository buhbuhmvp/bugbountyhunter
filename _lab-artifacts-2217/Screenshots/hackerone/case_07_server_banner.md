# Server header discloses software (CWE-CWE-200)

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Server header discloses software (CWE-CWE-200) |
| **Weakness** | CWE-200 |
| **Severity** | Info |
| **CVSS v3.1** | not scored |
| **Affected asset** | http://127.0.0.1:8138 |
| **Description** | Server header discloses software was identified on http://127.0.0.1:8138. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138`<br>2. Observe the response/inspection result described in the Proof of Concept.<br>3. The scanner recorded: `Server: BaseHTTP/0.6 Python/3.14.3` |
| **Proof of Concept** | Payload: <br><br>Evidence recorded by the scanner:<br>Server: BaseHTTP/0.6 Python/3.14.3 |
| **Impact** | Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix. |
| **Remediation** | Not a vulnerability by itself. For production hardening you can suppress or spoof it, but treat the real risk as the versions behind it - patch those. |
| **References** | https://cwe.mitre.org/data/definitions/CWE-200.html |

## Description

Server header discloses software was identified on http://127.0.0.1:8138.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138`
2. Observe the response/inspection result described in the Proof of Concept.
3. The scanner recorded: `Server: BaseHTTP/0.6 Python/3.14.3`

## Proof of Concept

Payload: 

Evidence recorded by the scanner:
Server: BaseHTTP/0.6 Python/3.14.3

## Impact

Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix.

## Remediation

Not a vulnerability by itself. For production hardening you can suppress or spoof it, but treat the real risk as the versions behind it - patch those.

## References

https://cwe.mitre.org/data/definitions/CWE-200.html

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `E:\Projects\BugBountyHunter\Screenshots\validation\07_server_banner.html` | 4 KB |
| Validation proof (PNG) | `E:\Projects\BugBountyHunter\Screenshots\validation\07_server_banner.png` | 72 KB |
| Full-scan video (proof of verification) | `E:\Projects\BugBountyHunter\Screenshots\video\scan_20260912_105818.mp4` | 648 KB |
| Exploit-code HTML | `E:\Projects\BugBountyHunter\Screenshots\video\20260912_105818_exploits.html` | 3 KB |

_Attach the video and the screenshots — a triage reviewer verifies the reproduction themselves._

---

**DO NOT SUBMIT YET:** this finding is a scanner SIGNAL (INFO) that was not reproduced by hand — reproduce it, capture the video/screenshot, then submit.

_Generated 2026-09-12 16:41 by BugBountyHunter bbh_h1 (finding #7, confidence: scanner signal)._