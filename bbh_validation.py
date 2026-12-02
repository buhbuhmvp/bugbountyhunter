#!/usr/bin/env python3
"""bbh_validation.py — proof of validation for a BugBountyHunter finding.

Two artifacts per finding, written beside the app:

    Screenshots/validation/
        01_xss_reflect.html    the standalone proof: POC code, the exact request, the
                               response, the vulnerable-vs-fixed contrast, the verdict
        01_xss_reflect.png     a screenshot of that very file
        index.html             gallery of every proof

Verdicts are honest and differentiated:
  VALIDATED       — the probe reproduced on re-test
  FIX CONFIRMED   — reproduced on the affected path, gone on the `_fixed` sibling
  NOT REPRODUCED  — did not reproduce; treat as a scanner candidate, not a finding

Benign by construction: the payloads are markers that only reveal whether input is handled
unsafely. Nothing is exploited, modified, or extracted.

    python bbh_validation.py --from-scan http://127.0.0.1:8138/xss
    python bbh_validation.py --findings findings.json
"""
import argparse
import base64
import datetime
import html
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def get(url, timeout=9):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BugBountyHunter validation"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace"), None
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "replace"), None
        except Exception:
            return e.code, "", None
    except Exception as e:
        return None, "", "%s: %s" % (type(e).__name__, str(e)[:120])


def payloads(url):
    try:
        q = urllib.parse.urlparse(str(url)).query
        return [v for _k, v in urllib.parse.parse_qsl(q, keep_blank_values=True) if v]
    except Exception:
        return []


def fixed_sibling(url):
    p = urllib.parse.urlparse(str(url))
    path = p.path.rstrip("/")
    if not path or path.endswith("_fixed"):
        return None
    return "%s://%s%s_fixed%s" % (p.scheme, p.netloc, path,
                                  ("?" + p.query) if p.query else "")


def focus(body, marker, span=900):
    body = re.sub(r"(?is)<style.*?</style>", "[…style removed…]", body or "")
    body = re.sub(r"(?is)<script.*?</script>", "[…script removed…]", body or "")
    i = body.find(marker) if marker else -1
    if i < 0:
        for kw in ("alert", "popups", "SELECT", "WHERE", "root:", "uid=0", "sql"):
            j = body.find(kw)
            if j >= 0:
                i = j
                break
    if i < 0:
        return body[:span]
    s, e = max(0, i - span // 3), min(len(body), i + span)
    return ("…" if s else "") + body[s:e] + ("…" if e < len(body) else "")


def verdict_for(f, body, marker):
    """(verdict-ish ok, detail). BBH has no verify module, so the check is the marker the
    scanner relied on: an escaped echo is NOT a reproduction."""
    if marker and marker in (body or ""):
        return True, "marker %r returned by the endpoint on re-test" % marker[:40]
    if marker:
        esc = marker.replace("<", "&lt;").replace(">", "&gt;")
        if esc in (body or "") or marker.replace("<", "&lt;") in (body or ""):
            return False, ("payload came back HTML-escaped — not exploitable as-is "
                           "(the scanner's own evidence was: %s)" % str(f.get("evidence"))[:70])
        return False, "marker %r is not present in the response" % marker[:40]
    return False, "no payload to re-test — this is a header/behaviour finding"


CSS = """body{background:#0b0f14;color:#e6edf3;font:13px/1.55 Consolas,monospace;margin:0;
padding:20px}h1{font-size:17px;color:#00ff8c;margin:0 0 3px}h2{font-size:13px;color:#f0a500;
margin:20px 0 6px;text-transform:uppercase;letter-spacing:.06em}.meta{color:#93a4b8;
font-size:11.5px;margin-bottom:10px}.box{border:1px solid #2a3341;border-radius:8px;
padding:10px 12px;background:#121821;margin:8px 0}pre{white-space:pre-wrap;
word-break:break-all;margin:6px 0 0}.hit{border-color:#f85149}mark{background:#7a1010;
color:#fff;padding:0 2px}.ok{border-color:#00ff8c}.tag{display:inline-block;
border:1px solid #00ff8c;color:#00ff8c;border-radius:20px;padding:1px 9px;font-size:10.5px}
.bad{display:inline-block;border:1px solid #f85149;color:#f85149;border-radius:20px;
padding:1px 9px;font-size:10.5px}table{border-collapse:collapse;width:100%}
th,td{border:1px solid #2a3341;padding:5px 8px;text-align:left;font-size:12px}
th{color:#93a4b8;font-weight:600}"""


def page_html(f, target, idx, vuln, fixed, verdict, why, marker):
    try:
        import cwe_catalog
        cwe_d = cwe_catalog.get(f.get("cwe")) or {}
    except Exception:
        cwe_d = {}
    url = str(f.get("url") or "")

    def esc(x):
        return html.escape(str(x if x is not None else ""))

    def resp_block(res, label):
        if not res:
            return ('<div class="meta">no _fixed sibling on this target.</div>')
        status, body, err = res
        if err:
            return '<div class="box"><b>%s</b><pre>%s</pre></div>' % (esc(label), esc(err))
        snip = focus(body, marker)
        if marker and marker in snip:
            snip = esc(snip).replace(esc(marker), "<mark>%s</mark>" % esc(marker))
        else:
            snip = esc(snip)
        return ('<div class="box%s"><b>%s</b> — HTTP %s, %d bytes<pre>%s</pre></div>'
                % (" hit" if (marker and marker in (body or "")) else "", esc(label),
                   esc(status), len(body or ""), snip))

    badge = ('<span class="tag">VALIDATED</span>' if verdict == "VALIDATED"
             else '<span class="tag">FIX CONFIRMED</span>' if verdict == "FIX CONFIRMED"
             else '<span class="bad">NOT REPRODUCED</span>')
    rows = [("Target", target), ("Affected URL", url),
            ("Weakness", "%s — %s" % (f.get("cwe") or "?", cwe_d.get("name") or "unclassified")),
            ("Severity", "%s%s" % (f.get("sev") or "?", (" / CVSS %.1f %s" % (
                float(f["cvss"]), f.get("rating") or "")) if f.get("cvss") is not None else "")),
            ("Attack path", f.get("path") or f.get("extra") or "-"),
            ("Verdict", badge + " " + esc(why))]
    return """<!doctype html><html><head>
<!-- gc-theme -->
<link rel="stylesheet" href="gc-theme.css">
<meta charset="utf-8">
<title>Validation proof #%d — %s</title><style>%s</style></head><body>
<h1>&#128737; Proof of validation — #%d %s</h1>
<div class="meta">Generated %s by BugBountyHunter &#183; authorized testing only</div>
<table>%s</table>
<h2>1 &#183; Exploit / validation code</h2>
<div class="box"><b>Payload sent (benign marker)</b><pre>%s</pre></div>
<div class="box"><b>Reproduce with curl</b><pre>curl -s -i '%s'</pre></div>
<h2>2 &#183; Response evidence</h2>
%s%s
<h2>3 &#183; Verdict</h2>
<div class="box%s">%s<div class="meta">%s</div></div>
<div class="meta">Payloads are benign markers: they reveal whether input is handled
unsafely. No exploitation, no modification, no data extraction was performed.</div>
</body></html>""" % (
        idx, esc(f.get("title") or f.get("key")), CSS, idx, esc(f.get("title") or ""),
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "".join("<tr><th>%s</th><td>%s</td></tr>" % (esc(k), v if k == "Verdict" else esc(v))
                for k, v in rows),
        esc(", ".join(payloads(url))) or "(no parameter payload)",
        esc(url),
        resp_block(vuln, "Response from the affected endpoint"),
        resp_block(fixed, "Response from the _fixed endpoint (same probe)") if fixed else "",
        " ok" if verdict == "VALIDATED" else " hit", badge, esc(why))


def prove(target, findings, max_items=12, shots=None, emit=print):
    import bbh_shots
    d = shots or bbh_shots.shots_dir()
    out_dir = os.path.join(d, "validation")
    os.makedirs(out_dir, exist_ok=True)
    for name in os.listdir(out_dir):
        if re.match(r"^\d+_.*\.(html|png)$", name) or name == "index.html":
            try:
                os.remove(os.path.join(out_dir, name))
            except Exception:
                pass

    arts = []
    for i, f in enumerate(list(findings or [])[:max_items], 1):
        key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
        url = str(f.get("url") or target)
        marker = (payloads(url) or [""])[0]
        vuln = get(url)
        ok, detail = verdict_for(f, vuln[1], marker)
        fx = fixed_sibling(url)
        f_res = get(fx) if fx else None
        fixed_clean = bool(fx) and not verdict_for(f, (f_res or (None, "", None))[1], marker)[0]
        if ok and fixed_clean:
            verdict = "FIX CONFIRMED"
        elif ok:
            verdict = "VALIDATED"
        else:
            verdict = "NOT REPRODUCED"
        why = detail + ("" if not fx else (", and the fixed path is clean" if fixed_clean
                                          else " (the _fixed path shows it too)"))
        doc = page_html(f, target, i, vuln, f_res, verdict, why, marker)
        hp = os.path.join(out_dir, "%02d_%s.html" % (i, key))
        with open(hp, "w", encoding="utf-8") as fh:
            fh.write(doc)
        png = os.path.join(out_dir, "%02d_%s.png" % (i, key))
        shot, _tmp = bbh_shots._render(doc, png, "_vcard_%02d.html" % i)
        arts.append({"html": hp, "png": shot, "verdict": verdict, "key": key, "url": url})
        if emit:
            emit("  validation #%d %-15s %s" % (i, verdict, os.path.basename(hp)))
    gallery(out_dir, target, arts)
    return arts


def gallery(out_dir, target, arts):
    cards = []
    for a in arts:
        uri = ""
        if a.get("png") and os.path.exists(a["png"]):
            try:
                uri = "data:image/png;base64," + base64.b64encode(open(a["png"], "rb").read()).decode()
            except Exception:
                uri = ""
        stem = os.path.splitext(os.path.basename(a["html"]))[0]
        cards.append('<figure class="card"><img alt="%s" src="%s"><figcaption>%s &#183; %s '
                     '&nbsp;<a href="%s.html">open the proof</a></figcaption></figure>'
                     % (html.escape(stem), uri, html.escape(stem), html.escape(a["verdict"]),
                        html.escape(stem)))
    doc = """<!doctype html><html><head><meta charset="utf-8">
<title>BugBountyHunter — validation proofs</title><style>%s
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:14px}
.card{margin:0;background:#121821;border:1px solid #2a3341;border-radius:10px;padding:9px}
.card img{width:100%%;border-radius:6px;display:block}figcaption{color:#93a4b8;
font-size:11.5px;margin-top:7px}a{color:#00ff8c}</style></head><body>
<h1>Proof of validation — %d finding(s)</h1>
<div class="meta">Target <b>%s</b> &#183; generated %s &#183; one HTML proof + one screenshot
per finding</div><div class="grid">%s</div></body></html>""" % (
        CSS, len(cards), html.escape(str(target)),
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "".join(cards))
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(doc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-scan", default=None, help="scan this URL first, then prove")
    ap.add_argument("--findings", default=None)
    ap.add_argument("--max", type=int, default=12)
    a = ap.parse_args()
    if a.findings:
        d = json.load(open(a.findings, encoding="utf-8"))
        fs, tgt = (d.get("findings", d) if isinstance(d, dict) else d), "?"
    elif a.from_scan:
        import bugbounty_hunter as bbh
        s = bbh.Scan(a.from_scan, {"dirs": True, "xss": True, "sqli": True, "cmdi": True})
        s.run()
        fs, tgt = s.findings, a.from_scan
    else:
        print("pass --from-scan URL or --findings FILE")
        return 2
    arts = prove(tgt, fs, max_items=a.max)
    print("\n%d proof(s) written" % len(arts))
    for x in arts:
        print("  %-15s %s (png: %s)" % (x["verdict"], os.path.basename(x["html"]),
                                        os.path.basename(x["png"]) if x["png"] else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
