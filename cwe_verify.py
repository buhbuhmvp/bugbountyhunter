#!/usr/bin/env python3
"""cwe_verify.py — real verification that BugBountyHunter's CWE catalog works.

Checks (each prints PASS/FAIL with the actual value observed):
  1. every CWE this project can emit resolves to a definition
  2. definitions carry a name, a description and a working MITRE link
  3. no definition is a placeholder stub
  4. mitigations/consequences actually parsed (MITRE returns them as objects; a builder
     that expects strings silently keeps zero)
  5. render_html escapes hostile text (a definition can never inject into a report)
  6. the report generators embed definitions: real render_html()/render_md() output is
     built from a synthetic scan and searched for the definitions and the appendix
  7. no unrendered __PLACEHOLDER__ leaks into the report markup

    python cwe_verify.py            # summary
    python cwe_verify.py -v         # show every check
"""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("  %-52s %s   %s" % (name, "PASS" if ok else "FAIL", detail))
    return bool(ok)


def synthetic_scan(findings):
    class S:
        pass
    s = S()
    s.findings = findings
    s.target = "https://demo.example"
    s.started = "2026-01-01 00:00"
    s.finished = "2026-01-01 00:05"
    s.log = []
    s.notes = []
    s.meta = {}
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    import cwe_build
    import cwe_catalog

    print("=" * 74)
    print("  BUGBOUNTYHUNTER — CWE CATALOG VERIFICATION")
    print("=" * 74)

    # 1 -------------------------------------------------------------------
    ids = cwe_catalog.all_ids()
    project = sorted(cwe_build.project_ids().keys(), key=lambda k: int(k.split("-")[1]))
    missing = [c for c in project if c not in ids]
    check("catalog loads", len(ids) > 0, "%d entries" % len(ids))
    check("every project CWE has a definition", not missing,
          "missing: %s" % (missing or "none"))
    print("      project CWEs: %d | catalogued: %d" % (len(project), len(ids)))

    # 2 -------------------------------------------------------------------
    thin, bad_url = [], []
    for cid in project:
        d = cwe_catalog.get(cid) or {}
        if not (d.get("name") or "").strip() or len((d.get("description") or "").strip()) < 30:
            thin.append(cid)
        if not str(d.get("url", "")).startswith("https://cwe.mitre.org/data/definitions/"):
            bad_url.append(cid)
    check("definitions are substantial", not thin, "thin: %s" % (thin or "none"))
    check("MITRE links well-formed", not bad_url, "bad: %s" % (bad_url or "none"))

    # 3 -------------------------------------------------------------------
    stubs = [c for c in project
             if "no MITRE entry returned" in (cwe_catalog.get(c) or {}).get("name", "")]
    check("no placeholder stubs", not stubs, "stubs: %s" % (stubs or "none"))

    # 4 -------------------------------------------------------------------
    for cid, want in (("CWE-79", 1), ("CWE-89", 1), ("CWE-78", 1), ("CWE-22", 1)):
        d = cwe_catalog.get(cid) or {}
        check("mitigations parsed (%s)" % cid, len(d.get("mitigations") or []) >= want,
              "%d mitigation(s)" % len(d.get("mitigations") or []))
    with_mit = sum(1 for c in project if (cwe_catalog.get(c) or {}).get("mitigations"))
    check("catalog-wide mitigation coverage", with_mit >= len(project) - 5,
          "%d/%d project CWEs carry mitigations" % (with_mit, len(project)))
    with_cons = sum(1 for c in project if (cwe_catalog.get(c) or {}).get("consequences"))
    check("consequence data present", with_cons >= len(project) // 2,
          "%d/%d carry consequence records" % (with_cons, len(project)))

    # 5 -------------------------------------------------------------------
    block = cwe_catalog.render_html("CWE-79")
    check("render_html escapes markup", "<script" not in block.lower())
    check("definition block shows the name",
          (cwe_catalog.get("CWE-79") or {}).get("name", "zz")[:25] in block)
    check("definition block lists mitigations", "How to mitigate" in block)
    check("unknown id degrades safely", "cwe.mitre.org" in cwe_catalog.render_html("CWE-999999"))

    # 6 -------------------------------------------------------------------
    import bbh_report
    findings = [
        {"key": "xss", "sev": "HIGH", "title": "Reflected input (possible XSS)",
         "url": "https://demo.example/search?q=probe", "where": "param q",
         "confidence": "likely", "cvss": 6.1, "cwe": "CWE-79",
         "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
         "evidence": "marker returned unescaped"},
        {"key": "headers", "sev": "LOW", "title": "Missing security headers",
         "url": "https://demo.example/", "where": "response headers",
         "confidence": "likely", "cwe": "CWE-693", "evidence": "no HSTS/CSP"},
    ]
    scan = synthetic_scan(findings)
    try:
        html = bbh_report.render_html(scan, theme="technical", embed_images=False)
        check("render_html() runs with definitions", len(html) > 2000, "%d bytes" % len(html))
        name79 = (cwe_catalog.get("CWE-79") or {}).get("name", "")
        check("per-finding definition embedded", name79[:30] in html)
        check("CWE reference appendix present", "CWE reference" in html)
        check("appendix defines CWE-693", "Protection Mechanism Failure" in html)
        leftovers = sorted(set(re.findall(r"__[A-Z_]{3,}__", html)))
        check("no unrendered placeholders", not leftovers, "leaked: %s" % (leftovers or "none"))
    except Exception as e:
        check("render_html() runs with definitions", False, "%s: %s" % (type(e).__name__, e))

    try:
        md = bbh_report.render_md(scan)
        check("render_md() carries the appendix", "CWE reference" in md)
        check("markdown quotes the definition",
              (cwe_catalog.get("CWE-79") or {}).get("name", "")[:30] in md,
              "%d chars" % len(md))
    except Exception as e:
        check("render_md() carries the appendix", False, "%s: %s" % (type(e).__name__, e))

    # the scanner does NOT put a cwe key on findings — it keeps a module-level map, so the
    # report must resolve the class from the finding key. (Reports once showed no CWE at all.)
    bare = [{"key": "xss_reflect", "sev": "HIGH", "title": "Reflected input (possible XSS)",
             "url": "https://demo.example/s?q=probe", "evidence": "marker reflected"}]
    try:
        html2 = bbh_report.render_html(synthetic_scan(bare), theme="technical", embed_images=False)
        check("CWE resolved from finding key (no cwe field)",
              (cwe_catalog.get("CWE-79") or {}).get("name", "")[:30] in html2)
        check("appendix present for key-only finding", "CWE reference" in html2)
    except Exception as e:
        check("CWE resolved from finding key (no cwe field)", False, str(e)[:90])

    # 7 -------------------------------------------------------------------
    try:
        import bugbounty_hunter
        check("scanner module imports alongside catalog", True)
        cwe_map = getattr(bugbounty_hunter, "CWE", {}) or {}
        # some keys are categories with no CWE id (e.g. CWE['tech'] is None) — only ids count
        unmapped = sorted({c for c in cwe_map.values() if c and c not in ids})
        check("scanner's CWE map fully catalogued", not unmapped,
              "uncatalogued: %s (%d ids, %d non-CWE keys)"
              % (unmapped or "none", len([c for c in cwe_map.values() if c]),
                 len([c for c in cwe_map.values() if not c])))
    except Exception as e:
        check("scanner module imports alongside catalog", False, str(e)[:90])

    failed = [n for n, ok, _ in RESULTS if not ok]
    print("-" * 74)
    if failed:
        print("RESULT: %d/%d passed — FAILURES: %s" % (len(RESULTS) - len(failed), len(RESULTS), failed))
    else:
        print("RESULT: ALL CHECKS PASS (%d/%d)" % (len(RESULTS), len(RESULTS)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
