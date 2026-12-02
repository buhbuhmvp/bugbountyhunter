# SQL error signature on input (possible SQL injection) (CWE-CWE-89)

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | SQL error signature on input (possible SQL injection) (CWE-CWE-89) |
| **Weakness** | CWE-89 |
| **Severity** | Critical |
| **CVSS v3.1** | 9.8 — CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| **Affected asset** | http://127.0.0.1:8138/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2Csecret%20FROM%20users%20--&q=%27 |
| **Description** | SQL error signature on input (possible SQL injection) was identified on http://127.0.0.1:8138/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2Csecret%20FROM%20users%20--&q=%27. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2Csecret%20FROM%20users%20--&q=%27`<br>2. Observe the response/inspection result described in the Proof of Concept.<br>3. The scanner recorded: `sqli probe matched on parameter q` |
| **Proof of Concept** | Payload: <br><br>Evidence recorded by the scanner:<br>sqli probe matched on parameter q |
| **Impact** | Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix. |
| **Remediation** | Use parameterized queries / prepared statements everywhere - never concatenate user input into SQL. Suppress raw DB errors (generic error page + server-side logging). |
| **References** | https://cwe.mitre.org/data/definitions/CWE-89.html |

## Description

SQL error signature on input (possible SQL injection) was identified on http://127.0.0.1:8138/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2Csecret%20FROM%20users%20--&q=%27.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138/sqli_union?q=username%3D%27x%27%20UNION%20SELECT%201%2C2%2Csecret%20FROM%20users%20--&q=%27`
2. Observe the response/inspection result described in the Proof of Concept.
3. The scanner recorded: `sqli probe matched on parameter q`

## Proof of Concept

Payload: 

Evidence recorded by the scanner:
sqli probe matched on parameter q

## Impact

Depends on the class and the data the affected asset handles — see the CWE definition in the report appendix.

## Remediation

Use parameterized queries / prepared statements everywhere - never concatenate user input into SQL. Suppress raw DB errors (generic error page + server-side logging).

## References

https://cwe.mitre.org/data/definitions/CWE-89.html

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `E:\Projects\BugBountyHunter\Screenshots\validation\02_sqli_error.html` | 5 KB |
| Validation proof (PNG) | `E:\Projects\BugBountyHunter\Screenshots\validation\02_sqli_error.png` | 87 KB |
| Full-scan video (proof of verification) | `E:\Projects\BugBountyHunter\Screenshots\video\scan_20260912_224816.mp4` | 425 KB |
| Exploit-code HTML | `E:\Projects\BugBountyHunter\Screenshots\video\20260912_224816_exploits.html` | 2 KB |

_Attach the video and the screenshots — a triage reviewer verifies the reproduction themselves._

_Generated 2026-09-12 22:48 by BugBountyHunter bbh_h1 (finding #2, confidence: Critical)._