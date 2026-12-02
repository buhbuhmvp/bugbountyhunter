#!/usr/bin/env python3
"""bbh_h1.py — BugBountyHunter findings as a HackerOne triage report you can paste.

Same honesty rules as the rest of the rig: the weakness comes from the bundled MITRE
catalog (not memory), severity from CVSS with HackerOne's own banding, and anything the
scanner only *suspects* is stamped DO NOT SUBMIT YET. Attachments are listed only if the
files actually exist on disk.

    python bbh_h1.py --from-scan http://127.0.0.1:8138/xss
    python bbh_h1.py --findings findings.json --target http://host

Writes Screenshots/hackerone/<NN>_<class>.md, <NN>_<class>_form.txt and one combined
hackerone_triage.md.
"""
import argparse
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

BANNER = ("AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy "
          "and only after you have reproduced the issue yourself. Never submit a scanner guess.")

# what HackerOne's triage form calls each of our classes
TITLES = {
    "xss_reflect": "Reflected cross-site scripting (XSS)",
    "xss": "Cross-site scripting (XSS)",
    "sqli_error": "SQL injection (error-based)",
    "sqli_union": "SQL injection (UNION-based)",
    "sqli": "SQL injection",
    "cmdi": "OS command injection",
    "ssti": "Server-side template injection",
    "lfi": "Local file inclusion / path traversal",
    "openredirect": "Open redirect",
    "secret_leak": "Sensitive information disclosure (secrets in source)",
    "dir_exposed": "Exposed directory / sensitive path",
    "cors": "Permissive CORS policy",
    "csrf": "Cross-site request forgery",
    "clickjack": "Clickjacking (missing frame protection)",
    "cookie_secure": "Cookie missing Secure/HttpOnly flags",
    "hsts": "Missing HSTS header",
    "csp": "Missing Content-Security-Policy",
    "web_security_headers": "Missing security headers",
    "server_disclosure": "Server/version information disclosure",
}


def h1_severity(cvss_score, fallback="Medium"):
    """HackerOne's own CVSS banding — a severity of '—' blocks the form."""
    try:
        s = float(cvss_score)
    except Exception:
        return fallback
    if s >= 9.0:
        return "Critical"
    if s >= 7.0:
        return "High"
    if s >= 4.0:
        return "Medium"
    if s > 0.0:
        return "Low"
    return "None"


def _cwe_of(f):
    try:
        import bbh_report
        return bbh_report._cwe_of(f)
    except Exception:
        return None


def _soft(f):
    """A finding is only 'likely' until someone reproduces it by hand."""
    conf = str(f.get("confidence") or f.get("rating") or "").lower()
    sev = str(f.get("sev") or f.get("severity") or "").lower()
    return conf in ("likely", "possible", "suspected") or sev in ("info", "low", "likely",
                                                                  "possible", "suspected")


def h1_fields(f, target):
    key = str(f.get("key") or "finding")
    cwe = _cwe_of(f)
    url = str(f.get("url") or target)
    payload = str(f.get("payload") or "")
    evidence = str(f.get("evidence") or f.get("detail") or "")
    fix = str(f.get("fix") or "")
    cvss = f.get("cvss") or f.get("cvss_score")
    sev = h1_severity(cvss, fallback=str(f.get("sev") or f.get("severity") or "Medium").capitalize())
    title = f.get("title") or TITLES.get(key, key.replace("_", " ").title())
    soft = _soft(f)

    steps = ["Open the affected asset: `%s`" % url]
    if payload:
        steps.append("Send the parameter with this value: `%s`" % payload)
    steps.append("Observe the response/inspection result described in the Proof of Concept.")
    if evidence:
        steps.append("The scanner recorded: `%s`" % evidence.replace("\n", " ")[:300])

    out = {
        "Title": title if not cwe else "%s (CWE-%s)" % (title, cwe.get("id") if isinstance(cwe, dict) else cwe),
        "Weakness": ("CWE-%s: %s" % (cwe.get("id"), cwe.get("name")))
                    if isinstance(cwe, dict) and cwe.get("id") else
                    (str(cwe) if cwe else "Unclassified — confirm the class before submitting"),
        "Severity": sev,
        "CVSS v3.1": ("%s — %s" % (cvss, f.get("vector") or f.get("cvss_vector") or ""))
                     if cvss else "not scored",
        "Affected asset": url,
        "Description": str(f.get("desc") or f.get("description") or
                           "%s was identified on %s." % (title, url)),
        "Steps To Reproduce": "\n".join("%d. %s" % (i, s) for i, s in enumerate(steps, 1)),
        "Proof of Concept": str(f.get("poc") or (
            "Payload: %s\n\nEvidence recorded by the scanner:\n%s" % (payload, evidence))
            if payload or evidence else "See the attached screenshot and video."),
        "Impact": str(f.get("impact") or
                      "Depends on the class and the data the affected asset handles — see the "
                      "CWE definition in the report appendix."),
        "Remediation": fix or "See the CWE definition's mitigations in the report appendix.",
        "References": ("https://cwe.mitre.org/data/definitions/%s.html"
                       % (cwe.get("id") if isinstance(cwe, dict) else cwe))
                      if cwe else "",
        "_confidence": str(f.get("confidence") or f.get("rating") or "scanner signal"),
        "_submit_ready": not soft,
        "_blocker": ("this finding is a scanner SIGNAL (%s) that was not reproduced by hand — "
                     "reproduce it, capture the video/screenshot, then submit."
                     % str(f.get("confidence") or f.get("sev") or "likely")),
    }
    return out


def _artifacts(idx, key):
    """Proof files that exist: shot card, validation proof, dossier, session video."""
    import bbh_shots
    base = bbh_shots.shots_dir()
    out = []

    def add(label, path):
        if path and os.path.exists(path) and os.path.getsize(path) > 0:
            out.append((label, path, os.path.getsize(path)))

    pref = "%02d_%s" % (idx, key or "")
    for sub, label in (("validation", "Validation proof"), ("dossiers", "Evidence dossier")):
        d = os.path.join(base, sub)
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                if fn.startswith(pref):
                    add("%s (%s)" % (label, fn.rsplit(".", 1)[-1].upper()), os.path.join(d, fn))
    if os.path.isdir(base):
        for fn in sorted(os.listdir(base)):
            if fn.startswith(pref) and fn.lower().endswith((".png", ".jpg")):
                add("Scanner screenshot", os.path.join(base, fn))
        vids = [os.path.join(base, f) for f in os.listdir(base)
                if f.lower().endswith((".mp4", ".gif"))]
        if vids:
            add("Session video (proof of verification)", max(vids, key=os.path.getmtime))
    vd = os.path.join(base, "video")
    if os.path.isdir(vd):
        vids = [os.path.join(vd, f) for f in os.listdir(vd) if f.endswith(".mp4")]
        if vids:
            add("Full-scan video (proof of verification)", max(vids, key=os.path.getmtime))
        exps = [os.path.join(vd, f) for f in os.listdir(vd) if f.endswith("_exploits.html")]
        if exps:
            add("Exploit-code HTML", max(exps, key=os.path.getmtime))
    return out


def render_md(f, target, idx=1):
    fl = h1_fields(f, target)
    L = ["# %s" % fl["Title"], "", "> %s" % BANNER, "",
         "| HackerOne field | Value |", "|---|---|"]
    for k, v in fl.items():
        if k.startswith("_"):
            continue
        L.append("| **%s** | %s |" % (k, str(v).replace("\n", "<br>").replace("|", "\\|")[:600]))
    L += ["", "## Description", "", fl["Description"], "",
          "## Steps To Reproduce", "", fl["Steps To Reproduce"], "",
          "## Proof of Concept", "", fl["Proof of Concept"], "",
          "## Impact", "", fl["Impact"], "",
          "## Remediation", "", fl["Remediation"], "",
          "## References", "", fl["References"], ""]
    arts = _artifacts(idx, f.get("key"))
    if arts:
        L += ["## Evidence / attachments", "", "| artifact | file | size |", "|---|---|---|"]
        for label, path, size in arts:
            L.append("| %s | `%s` | %.0f KB |" % (label, path, size / 1024.0))
        L += ["", "_Attach the video and the screenshots — a triage reviewer verifies the "
              "reproduction themselves._", ""]
    if not fl["_submit_ready"]:
        L += ["---", "", "**DO NOT SUBMIT YET:** %s" % fl["_blocker"], ""]
    L += ["_Generated %s by BugBountyHunter bbh_h1 (finding #%d, confidence: %s)._"
          % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), idx, fl["_confidence"])]
    return "\n".join(L)


def form_view(f, target, idx=1):
    fl = h1_fields(f, target)
    out = ["=" * 72, "HACKERONE TRIAGE FORM — finding #%d" % idx,
           "confidence: %s   submit-ready: %s"
           % (fl["_confidence"], "YES" if fl["_submit_ready"] else "NOT YET"),
           "=" * 72, ""]
    for k, v in fl.items():
        if k.startswith("_"):
            continue
        out += ["--- %s ---" % k, str(v), ""]
    arts = _artifacts(idx, f.get("key"))
    if arts:
        out += ["--- Attachments (attach these to the report) ---", ""]
        for label, path, size in arts:
            out += ["  %-46s %s (%.0f KB)" % (label, path, size / 1024.0)]
        out += [""]
    if not fl["_submit_ready"]:
        out += ["!! " + fl["_blocker"], ""]
    out += [BANNER, ""]
    return "\n".join(out)


def _exposure_section_md(row):
    """The exposed-data block for ONE case (never a shared, all-findings table)."""
    from exposure import POLICY
    mode = ("MASKED PROOF (capture on)" if row.get("capture") == "on"
            else "CATEGORIES AND COUNTS ONLY (capture off)")
    L = ["", "## Data exposure", "", "**Capture mode:** %s" % mode]
    if row.get("summary"):
        L += ["", "_%s_" % row["summary"]]
    L += ["", "| category | severity | matches | PII |", "|---|---|---|---|"]
    for e in row.get("exposures") or []:
        L.append("| %s | %s | %d | %s |" % (e.get("category"), e.get("severity"),
                                            e.get("count", 0),
                                            "yes" if e.get("is_pii") else ""))
    if row.get("capture") == "on":
        for e in row.get("exposures") or []:
            for pr in e.get("proof") or []:
                L.append("")
                L.append("- `%s` — %s" % (e["category"], pr.get("masked")))
                L.append("  - context (other values masked): `%s`"
                         % str(pr.get("context"))[:180])
    if row.get("advice"):
        L += ["", "> **%s**" % row["advice"]]
    L += ["", "> _%s_" % POLICY, ""]
    return "\n".join(L)


def export(findings, target, out_dir=None, quiet=True, capture_data=None):
    """ONE self-contained case file per finding — that is the submission unit.

    HackerOne takes one report per vulnerability. The old all-in-one
    `hackerone_triage.md` was the wrong artifact: triage splits a bundle, the split report
    loses its evidence links, and a dump reads as automation rather than a finding. Each
    `case_NN_<class>.md` below stands alone — every H1 field prefilled, this case's evidence
    list, and this case's own data-exposure block.
    """
    import bbh_shots
    try:
        import exposure as expo
    except Exception:
        expo = None
    on = expo.enabled(capture_data) if expo else False
    out_dir = out_dir or os.path.join(bbh_shots.shots_dir(), "hackerone")
    os.makedirs(out_dir, exist_ok=True)
    files = []
    rows = 0
    for i, f in enumerate(findings or [], 1):
        key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
        row = None
        if expo:
            exps = expo.find_exposures(f.get("body") or f.get("evidence") or "", on)
            if exps:
                # find_exposures -> list of dicts (category/severity/count/is_pii/proof).
                # summarise() is a ONE-LINE STRING for logs — not the data structure.
                row = {"finding": key, "capture": "on" if on else "off",
                       "exposures": exps,
                       "summary": expo.summarise(exps, on),
                       "advice": expo.stop_advice(exps)}
                rows += 1
        body_md = render_md(f, target, i)
        if row:
            body_md += _exposure_section_md(row)
        txt_md = form_view(f, target, i)
        # The toggle is enforced on the WRITTEN FILE, not just in the exposure section: a
        # finding's evidence field can carry a raw response excerpt, and that must not slip
        # past capture-off.
        if expo:
            body_md = expo.scrub(body_md, capture_data)
            txt_md = expo.scrub(txt_md, capture_data)
        md = os.path.join(out_dir, "case_%02d_%s.md" % (i, key))
        txt = os.path.join(out_dir, "case_%02d_%s_form.txt" % (i, key))
        open(md, "w", encoding="utf-8").write(body_md)
        open(txt, "w", encoding="utf-8").write(txt_md)
        files += [md, txt]

    idx = os.path.join(out_dir, "README.txt")
    with open(idx, "w", encoding="utf-8") as fh:
        fh.write("HackerOne case files — ONE CASE PER FILE\n\n%s\n\n" % BANNER)
        fh.write("Submit ONE case at a time, in the order the H1 form asks: Title, "
                 "Weakness,\nSeverity, CVSS, Affected asset, Description, Steps To "
                 "Reproduce, Proof Of\nConcept, Impact, Remediation, References.\n\n")
        fh.write("Data capture: %s\n\n" % ("ON (masked proof)" if on else
                                           "OFF (categories and counts only)"))
        fh.write("%-8s %-34s %-9s %s\n" % ("case", "file", "ready", "title"))
        for i, f in enumerate(findings or [], 1):
            fl = h1_fields(f, target)
            key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
            fh.write("%-8s %-34s %-9s %s\n"
                     % ("case_%02d" % i, "case_%02d_%s.md" % (i, key),
                        "YES" if fl["_submit_ready"] else "NOT YET",
                        str(fl["Title"])[:60]))
        fh.write("\nCases marked NOT YET were not reproduced by hand. Reproduce first.\n")
    if not quiet:
        print("\nHackerOne case files: %d (one per finding) — index: %s\n" % (len(files), idx))
        if rows:
            print("Data-exposure blocks written: %d case(s), capture %s"
                  % (rows, "ON (masked)" if on else "OFF (categories only)"))
    return files, idx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://127.0.0.1:8138")
    ap.add_argument("--from-scan", default=None, help="URL to scan with the BBH engine")
    ap.add_argument("--findings", default=None)
    a = ap.parse_args()
    target = a.from_scan or a.target
    if a.findings:
        d = json.load(open(a.findings, encoding="utf-8"))
        fs = d.get("findings", d) if isinstance(d, dict) else d
    else:
        import bugbounty_hunter as bbh
        sc = bbh.Scan(target, {"dirs": True, "xss": True, "sqli": True, "cmdi": True,
                               "ssti": True, "redirect": True, "lfi": True,
                               "exploit_only": False})
        sc.run()
        fs = sc.findings
        try:
            import bbh_shots
            bbh_shots.capture_findings(target, fs)
        except Exception as e:
            print("  (shots unavailable: %s)" % str(e)[:90])
        try:
            import bbh_validation
            bbh_validation.prove(target, fs, emit=print)
        except Exception as e:
            print("  (validation unavailable: %s)" % str(e)[:90])
    files, combined = export(fs, target, quiet=False)
    print("findings: %d | files: %d" % (len(fs), len(files)))
    print("combined: %s" % combined)
    return 0


if __name__ == "__main__":
    sys.exit(main())
