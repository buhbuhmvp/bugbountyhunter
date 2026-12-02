#!/usr/bin/env python3
"""bbh_check_reports.py — verify the report files a real scan just produced.

Asserts against the artifacts on disk (not against intent):
  1. the markdown report exists and carries the CWE appendix
  2. the HTML report exists and carries the CWE appendix
  3. every CWE referenced by a finding has its MITRE definition quoted in the HTML
  4. findings that were captured have their shot embedded as base64 (self-contained)
  5. no unrendered __PLACEHOLDER__ leaked anywhere
  6. the Screenshots gallery exists, links the PNGs and embeds them base64

    python bbh_check_reports.py --html bbreport.executive.html --md bbreport.md
"""
import argparse
import base64
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("  %-50s %s   %s" % (name, "PASS" if ok else "FAIL", detail))
    return bool(ok)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--html", default="bbreport.executive.html")
    ap.add_argument("--md", default="bbreport.md")
    ap.add_argument("--shots", default=None)
    a = ap.parse_args()

    import cwe_catalog

    print("=" * 74)
    print("  BUGBOUNTYHUNTER — REPORT ARTIFACT VERIFICATION")
    print("=" * 74)

    md = open(a.md, encoding="utf-8", errors="replace").read() if os.path.exists(a.md) else ""
    check("markdown report written", bool(md), "%s (%d chars)" % (a.md, len(md)))
    check("markdown carries CWE appendix", "CWE reference" in md)

    html_path = a.html
    if not os.path.exists(html_path):
        import glob
        cands = [p for p in glob.glob("bbreport*.html")]
        html_path = cands[0] if cands else html_path
    html = open(html_path, encoding="utf-8", errors="replace").read() \
        if os.path.exists(html_path) else ""
    check("html report written", bool(html), "%s (%d bytes)" % (html_path, len(html)))
    check("html carries CWE appendix", "CWE reference" in html)

    # which CWEs does this report actually reference?
    import html as _html
    refs = sorted(set(re.findall(r"CWE-\d+", html)))
    plain = _html.unescape(re.sub(r"<[^>]+>", " ", html))
    missing = [c for c in refs
               if (cwe_catalog.get(c) or {}).get("name", "")[:40] not in plain]
    check("every referenced CWE is defined in the page", not missing,
          "%d referenced, undefined: %s" % (len(refs), missing or "none"))
    if refs:
        d = cwe_catalog.get(refs[0]) or {}
        print("      first definition quoted: %s — %s" % (refs[0], (d.get("name") or "")[:52]))

    imgs = re.findall(r"<img[^>]+src=['\"]data:image/(png|jpeg);base64,", html)
    check("evidence shots embedded (self-contained)", len(imgs) > 0,
          "%d embedded image(s)" % len(imgs))
    leftovers = sorted(set(re.findall(r"__[A-Z_]{3,}__", html)))
    check("no unrendered placeholders", not leftovers, "leaked: %s" % (leftovers or "none"))
    check("authorized-scope language retained",
          "authorized" in html.lower() or "indicators" in html.lower())

    import bbh_shots
    sd = a.shots or bbh_shots.shots_dir()
    pngs = sorted(f for f in os.listdir(sd) if f.lower().endswith(".png")) \
        if os.path.isdir(sd) else []
    total = sum(os.path.getsize(os.path.join(sd, f)) for f in pngs)
    check("shot PNGs on disk", bool(pngs),
          "%d file(s), %.0f KB, folder %s" % (len(pngs), total / 1024.0, sd))
    gi = os.path.join(sd, "index.html")
    gal = open(gi, encoding="utf-8", errors="replace").read() if os.path.exists(gi) else ""
    check("gallery index written", bool(gal), "%d bytes" % len(gal))
    check("gallery embeds the shots", gal.count("data:image/png;base64,") >= len(pngs),
          "%d embedded of %d" % (gal.count("data:image/png;base64,"), len(pngs)))
    if pngs:
        tiny = [f for f in pngs if os.path.getsize(os.path.join(sd, f)) < 3000]
        check("no blank/empty shots", not tiny, "suspect: %s" % (tiny or "none"))

    failed = [n for n, ok, _ in RESULTS if not ok]
    print("-" * 74)
    if failed:
        print("RESULT: %d/%d passed — FAILURES: %s"
              % (len(RESULTS) - len(failed), len(RESULTS), failed))
    else:
        print("RESULT: ALL CHECKS PASS (%d/%d)" % (len(RESULTS), len(RESULTS)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
