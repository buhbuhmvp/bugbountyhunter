#!/usr/bin/env python3
"""Does BBH's per-case exposure block actually render, and does it stay masked?

The lab scan found no exposed data in BBH's findings, so the exposure path was never
exercised. This drives it directly with a synthetic leaking response — capture ON and OFF —
and asserts the safety property on the WRITTEN FILE (not on the object in memory).
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bbh_h1

LEAK = ('<h1>Members</h1><table>'
        '<tr><td>Dana Reyes</td><td>dana.reyes@example-corp.com</td><td>4111 1111 1111 1111</td>'
        '<td>078-05-1120</td><td>PHPSESSID=9f8e7d6c5b4a39281706</td></tr></table>'
        '<!-- api_key: sk_live_51H8xQ2eZvKYlo2CxNqR7tGfP -->'
        'You have an error in your SQL syntax near unrecognized token')

CANARIES = ["dana.reyes@example-corp.com", "4111 1111 1111 1111", "078-05-1120",
            "9f8e7d6c5b4a39281706", "sk_live_51H8xQ2eZvKYlo2CxNqR7tGfP"]

finding = {"key": "exposed_member_table", "sev": "HIGH", "title": "Member data exposed",
           "url": "http://127.0.0.1:8138/members?id=1", "evidence": LEAK[:400],
           "fix": "Parameterise the query and authorise the record.", "body": LEAK}

fails = 0
for label, cap in (("OFF (default)", False), ("ON (masked)", True)):
    d = tempfile.mkdtemp(prefix="bbh_expo_%s_" % ("on" if cap else "off"))
    files, idx = bbh_h1.export([finding], "http://127.0.0.1:8138", out_dir=d, quiet=True,
                               capture_data=cap)
    md = [f for f in files if f.endswith(".md")]
    text = open(md[0], encoding="utf-8").read() if md else ""
    print("\n=== capture %s" % label)
    print("    case file: %s (%d bytes)" % (os.path.basename(md[0]) if md else "(none)",
                                            len(text)))
    if "## Data exposure" not in text:
        print("    FAIL: no exposure section written")
        fails += 1
        continue
    mode = [l for l in text.splitlines() if "Capture mode" in l]
    print("    %s" % (mode[0] if mode else "(no mode line)"))
    for l in text.splitlines():
        if l.strip().startswith("- `") or "context (other values" in l:
            print("    %s" % l.strip()[:120])
    leaked = [c for c in CANARIES if c in text]
    print("    raw canaries present in the file: %s" % (leaked or "NONE"))
    if leaked:
        fails += 1
    if cap:
        if "MASKED PROOF" not in text:
            print("    FAIL: capture ON did not report masked proof")
            fails += 1
        if "sha256" not in text:
            print("    FAIL: capture ON wrote no hash")
            fails += 1
    else:
        if "capture off" not in text:
            print("    FAIL: capture OFF did not say so")
            fails += 1
        if "sha256" in text:
            print("    FAIL: capture OFF wrote proof anyway")
            fails += 1

print("\n" + "=" * 78)
print("RESULT: %s" % ("ALL CHECKS PASS" if not fails else "%d CHECK(S) FAILED" % fails))
sys.exit(1 if fails else 0)
