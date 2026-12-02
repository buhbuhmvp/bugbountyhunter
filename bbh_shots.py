#!/usr/bin/env python3
"""bbh_shots.py — capture scan shots and a gallery, the way Scan Suite+ does.

What this produces, beside the app:

    Screenshots/
        index.html              small gallery of every shot (self-contained)
        001_xss_reflect.png     one image per finding
        ...

Each image is rendered by headless Chrome from a card built out of the scanner's OWN
recorded request data: the probe URL, the payload inside it, the observation the scan
matched, the weakness class and severity, and the fix. That is what the scan saw — not a
screenshot of your desktop, and no user data.

It also sets `finding["proof"]` on every finding it captures, which bbh_report.render_html
already knows how to embed inline (base64, self-contained HTML).

    python bbh_shots.py --scan http://127.0.0.1:8138/     # scan then capture
    python bbh_shots.py --demo                            # sample card, no target
"""
import argparse
import base64
import datetime
import html
import os
import re
import subprocess
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


# --------------------------------------------------------------------------- paths
def app_dir():
    """Folder beside the app (works from source and from a PyInstaller exe)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return HERE


def shots_dir():
    """`Screenshots` beside the app; BBH_SHOTS overrides it (handy in tests)."""
    env = os.environ.get("BBH_SHOTS")
    if env:
        d = env
    else:
        d = os.path.join(app_dir(), "Screenshots")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        d = os.path.join(os.path.expanduser("~"), "BBH-Screenshots")
        os.makedirs(d, exist_ok=True)
    return d


def browser():
    try:
        import bbh_capture
        return bbh_capture.find_browser()
    except Exception:
        pass
    for c in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
              "chrome", "chromium", "google-chrome"):
        if os.path.sep in c:
            if os.path.exists(c):
                return c
        else:
            from shutil import which
            p = which(c)
            if p:
                return p
    return None


# --------------------------------------------------------------------------- content
def payloads_from_url(url):
    """The probe values the scanner put in the query string — i.e. what it sent."""
    try:
        q = urllib.parse.urlparse(str(url)).query
        if not q:
            return []
        return [v for _k, v in urllib.parse.parse_qsl(q, keep_blank_values=True) if v]
    except Exception:
        return []


def _cwe_line(cwe):
    if not cwe:
        return ""
    try:
        import cwe_catalog
        d = cwe_catalog.get(cwe) or {}
        if d.get("name"):
            return "%s — %s" % (cwe, d["name"])
    except Exception:
        pass
    return str(cwe)


def card_html(f, target, idx):
    """The evidence card that gets photographed: only what the scan recorded."""
    url = str(f.get("url") or "")
    vals = payloads_from_url(url)
    payload_html = ("<pre>%s</pre>" % html.escape(" , ".join(vals))) if vals \
        else "<pre>(no parameter payload — header/behaviour finding)</pre>"
    sev = str(f.get("sev") or "INFO")
    colour = {"CRITICAL": "#f85149", "HIGH": "#ff8c42", "MEDIUM": "#f0a500",
              "LOW": "#58a6ff", "INFO": "#8b949e"}.get(sev.upper(), "#8b949e")
    cvss = ""
    if f.get("cvss") is not None:
        cvss = "%.1f %s" % (float(f["cvss"]), f.get("rating") or "")
    bits = [("Weakness class", _cwe_line(f.get("cwe"))),
            ("CVSS", cvss),
            ("CVSS vector", f.get("vector") or ""),
            ("Observation", f.get("evidence") or ""),
            ("Fix", f.get("fix") or ""),
            ("Note", f.get("extra") or "")]
    rows = "".join(
        '<div class="box"><div class="lbl">%s</div><pre>%s</pre></div>'
        % (html.escape(k), html.escape(str(v)))
        for k, v in bits if v)
    return """<!doctype html><html><head>
<!-- gc-theme -->
<link rel="stylesheet" href="gc-theme.css">
<meta charset="utf-8"><style>
    body{background:#0b0f14;color:#e6edf3;font:13px/1.5 Consolas,monospace;margin:0;padding:18px}
    h1{font-size:16px;color:#00ff8c;margin:0 0 4px}
    .meta{color:#93a4b8;font-size:11.5px;margin-bottom:12px}
    .box{border:1px solid #2a3341;border-radius:8px;padding:10px;margin:8px 0;background:#121821}
    .lbl{color:#f0a500;font-size:11px;text-transform:uppercase;letter-spacing:1px}
    pre{white-space:pre-wrap;word-break:break-all;margin:6px 0 0}
    .hit{border-color:#f85149}
    .tag{display:inline-block;border:1px solid %(col)s;color:%(col)s;border-radius:20px;
         padding:1px 9px;font-size:10.5px}
    </style></head><body>
    <h1>&#128269; BugBountyHunter &mdash; evidence #%(idx)d</h1>
    <div class="meta">Finding <span class="tag">%(sev)s</span>
      <b>%(title)s</b> &nbsp; Target: %(target)s &nbsp; Captured: %(when)s</div>
    <div class="box hit"><div class="lbl">Probe sent (benign, from the scan)</div>%(payload)s</div>
    <div class="box"><div class="lbl">Request URL the scan made</div><pre>%(url)s</pre></div>
    %(rows)s
    <div class="meta">Rendered from the scanner's own recorded request data &mdash; no screen
    capture, no user data. Indicators only; confirm by hand before acting.</div>
    </body></html>""" % {
        "col": colour, "sev": html.escape(sev), "idx": idx,
        "title": html.escape(str(f.get("title") or f.get("key") or "")),
        "target": html.escape(str(target)), "payload": payload_html,
        "url": html.escape(url), "rows": rows,
        "when": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}


def _render(html_text, out_png, tmp_name):
    """Write the card beside the shot, photograph it with headless Chrome, keep the PNG."""
    d = shots_dir()
    tmp = os.path.join(d, tmp_name)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(html_text)
    b = browser()
    if not b:
        return None, tmp                       # evidence retained as HTML
    try:
        subprocess.run([b, "--headless=new", "--disable-gpu", "--no-sandbox",
                        "--hide-scrollbars", "--window-size=1100,820",
                        "--screenshot=%s" % out_png,
                        "file:///" + tmp.replace("\\", "/")],
                       timeout=60, capture_output=True)
    except Exception:
        pass
    ok = os.path.exists(out_png) and os.path.getsize(out_png) > 3000
    return (out_png if ok else None), tmp


def page_card_html(pg, target, idx):
    """A card for ONE page the scan visited — captured whether or not it found anything.

    Finding-only capture means a clean scan produces no images at all, which is exactly when a
    walkthrough is most useful ("here is every screen the scanner saw, and here is what it did").
    """
    hdrs = pg.get("headers") or {}
    keep = ("Server", "Content-Type", "X-Frame-Options", "Content-Security-Policy",
            "Strict-Transport-Security", "Set-Cookie", "Location")
    hdr_html = "".join(
        "<div class=\"box\"><div class=\"lbl\">%s</div><pre>%s</pre></div>"
        % (html.escape(k), html.escape(str(hdrs.get(k))[:400]))
        for k in keep if hdrs.get(k))
    body = str(pg.get("snippet") or "")
    return """<!doctype html><html><head><meta charset="utf-8"><style>
    body{background:#0b0f14;color:#e6edf3;font:13px/1.5 Consolas,monospace;margin:0;padding:18px}
    h1{font-size:16px;color:#00ff8c;margin:0 0 4px}
    .meta{color:#93a4b8;font-size:11.5px;margin-bottom:12px}
    .box{border:1px solid #2a3341;border-radius:8px;padding:10px;margin:8px 0;background:#121821}
    .lbl{color:#f0a500;font-size:11px;text-transform:uppercase;letter-spacing:1px}
    pre{white-space:pre-wrap;word-break:break-all;margin:6px 0 0}
    .big{border-color:#00ff8c}
    .tag{display:inline-block;border:1px solid #58a6ff;color:#58a6ff;border-radius:20px;
         padding:1px 9px;font-size:10.5px}
    </style></head><body>
    <h1>&#128247; BugBountyHunter &mdash; scan step %(idx)d</h1>
    <div class="meta">Step <span class="tag">%(step)s</span>
      &nbsp; Target: %(target)s &nbsp; Captured: %(when)s</div>
    <div class="box big"><div class="lbl">URL the scan requested</div><pre>%(url)s</pre></div>
    <div class="box"><div class="lbl">Response</div><pre>HTTP %(status)s &middot; %(bytes)s bytes &middot; %(ms)s ms &middot; %(ctype)s</pre></div>
    %(hdrs)s
    <div class="box"><div class="lbl">What the scanner saw (first %(blen)d chars of the body)</div><pre>%(body)s</pre></div>
    <div class="box"><div class="lbl">What the scan then did with this page</div><pre>%(did)s</pre></div>
    <div class="meta">Rendered from the scanner's own recorded request/response data &mdash; no screen
    capture, no user data, nothing modified.</div>
    </body></html>""" % {
        "idx": idx, "step": html.escape(str(pg.get("step") or "")),
        "target": html.escape(str(target)), "url": html.escape(str(pg.get("url") or "")),
        "status": html.escape(str(pg.get("status"))), "bytes": pg.get("bytes"),
        "ms": pg.get("ms"), "ctype": html.escape(str(pg.get("ctype") or "")[:60]),
        "hdrs": hdr_html, "body": html.escape(body[:900]), "blen": len(body),
        "did": html.escape(str(pg.get("did") or "(fetched only)")),
        "when": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}


def capture_pages(target, pages, max_shots=60, emit=print, tag="pages"):
    """Photograph EVERY page the scan visited. Returns the list of PNG paths."""
    if not pages:
        emit("no pages recorded to capture")
        return []
    d = os.path.join(shots_dir(), tag)
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    pngs, saved_html = [], []
    # clear last run's step captures so the gallery always shows exactly ONE scan (the same intent
    # as capture_findings) — otherwise every run piles more images into the walkthrough
    for name in os.listdir(d):
        if re.match(r"^\d{2}_.*\.png$", name) or re.match(r"^_bbhpage_\d+\.html$", name):
            try:
                os.remove(os.path.join(d, name))
            except Exception:
                pass
    for i, pg in enumerate(pages[:max_shots], 1):
        name = "%02d" % i
        out = os.path.join(d, "%s_%s.png" % (name, _slug(pg.get("url") or "page")))
        html_text = page_card_html(pg, target, i)
        png, tmp = _render(html_text, out, "_bbhpage_%s.html" % name)
        if png:
            pngs.append(png)
            emit("  step %02d PNG -> %s" % (i, os.path.basename(png)))
            # keep the HTML only when there is no renderer; a successful PNG means the temp temp
            # card is litter (these folders get handed to the operator as evidence)
            try:
                os.remove(tmp)
            except Exception:
                pass
        else:
            saved_html.append(tmp)
            emit("  step %02d kept as HTML (no renderer): %s" % (i, os.path.basename(tmp)))
    # index
    try:
        idx = os.path.join(d, "index.html")
        with open(idx, "w", encoding="utf-8") as fh:
            fh.write("<html><head><meta charset='utf-8'><title>BBH scan walkthrough</title>"
                     "<style>body{background:#0b0f14;color:#e6edf3;font:13px Consolas,monospace;"
                     "padding:16px}a{color:#58a6ff}img{width:520px;border:1px solid #2a3341;"
                     "border-radius:8px;margin:8px}figure{display:inline-block;margin:0 12px}</style>"
                     "</head><body><h2>Scan walkthrough &mdash; %s</h2><p>%d step(s)</p>"
                     % (html.escape(str(target)), len(pages)))
            for p in pngs:
                rel = os.path.basename(p)
                fh.write("<figure><a href='%s'><img src='%s'></a></figure>" % (rel, rel))
            fh.write("</body></html>")
        emit("  walkthrough gallery: %s" % idx)
    except Exception:
        pass
    return pngs


def _slug(u):
    s = "".join(ch if ch.isalnum() else "_" for ch in str(u).split("//")[-1])[:60]
    return s.strip("_") or "page"


def capture_findings(target, findings, max_shots=12, emit=print, cleanup_cards=True):
    """Photograph the evidence for each finding. Sets finding['proof'].

    Returns (shots, mode) where mode is 'png' (images written) or 'html' (browser missing,
    cards kept as HTML so the evidence is not lost).
    """
    shots, mode = [], "png"
    d = shots_dir()
    # clear last run's shots so a gallery always shows exactly one scan (same reason
    # Scan Suite+ clears its dossiers) — only files this module names are touched
    for name in os.listdir(d):
        if re.match(r"^\d{3}_.*\.png$", name) or re.match(r"^_card_\d{3}\.html$", name):
            try:
                os.remove(os.path.join(d, name))
            except Exception:
                pass
    for i, f in enumerate(list(findings or [])[:max_shots], 1):
        key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
        png = os.path.join(shots_dir(), "%03d_%s.png" % (i, key))
        card = "_card_%03d.html" % i
        got, tmp = _render(card_html(f, target, i), png, card)
        if got:
            shots.append(got)
            f["proof"] = got
        else:
            mode = "html"
            f["proof"] = tmp
        if cleanup_cards and got and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    if emit:
        emit("  evidence shots: %d %s -> %s"
             % (len(shots), "PNG" if mode == "png" else "(browser missing, HTML cards)",
                shots_dir()))
    return shots, mode


# --------------------------------------------------------------------------- gallery
def write_gallery(d=None, target=None, findings=None):
    """index.html in the Screenshots folder: every shot, self-contained."""
    d = d or shots_dir()
    pngs = sorted(f for f in os.listdir(d) if f.lower().endswith(".png"))
    cards = []
    for i, name in enumerate(pngs):
        path = os.path.join(d, name)
        try:
            uri = "data:image/png;base64," + base64.b64encode(open(path, "rb").read()).decode()
        except Exception:
            uri = ""
        title = html.escape(os.path.splitext(name)[0].replace("_", " "))
        cards.append(
            '<figure class="card"><img alt="%s" src="%s">'
            '<figcaption>%s &nbsp;<a href="%s" target="_blank">open</a></figcaption></figure>'
            % (title, uri, title, html.escape(name)))
    doc = """<!doctype html><html><head><meta charset="utf-8">
<title>BugBountyHunter — scan shots</title><style>
body{background:#0b0f14;color:#e6edf3;font:14px/1.5 "Segoe UI",system-ui,sans-serif;
     margin:0;padding:22px}
h1{font-size:19px;margin:0 0 4px}
p.sub{color:#93a4b8;font-size:12.5px;margin:0 0 18px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:14px}
.card{margin:0;background:#121821;border:1px solid #2a3341;border-radius:10px;padding:9px}
.card img{width:100%%;border-radius:6px;display:block}
figcaption{color:#93a4b8;font-size:11.5px;margin-top:7px}
a{color:#00ff8c}
.warn{border-left:3px solid #f0a500;padding:7px 11px;color:#f0a500;font-size:12px;
      margin:0 0 16px}
</style></head><body>
<h1>&#128269; BugBountyHunter &mdash; scan shots</h1>
<p class="sub">%(count)d capture(s) &middot; target <b>%(target)s</b> &middot; generated %(when)s
&middot; folder <code>%(folder)s</code></p>
<div class="warn">Each image is rendered from the scanner's own recorded request data.
Indicators only &mdash; confirm every item by hand, authorized targets only.</div>
<div class="grid">%(cards)s</div>
</body></html>""" % {"count": len(pngs), "target": html.escape(str(target or "n/a")),
                    "when": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
                    "folder": html.escape(d), "cards": "".join(cards)}
    out = os.path.join(d, "index.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return out


# --------------------------------------------------------------------------- optional CLI
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", default=None, help="target URL: scan it, then capture")
    ap.add_argument("--demo", action="store_true", help="sample finding, no target needed")
    ap.add_argument("--max", type=int, default=12)
    a = ap.parse_args()

    if a.demo or not a.scan:
        findings = [{"key": "xss_reflect", "sev": "HIGH", "title": "Reflected input (possible XSS)",
                     "url": "https://shop.example/search?q=probe9f2a%3C%22%3E%27",
                     "evidence": "payload reflected unescaped in the response body",
                     "fix": "Encode output; use context-aware escaping.",
                     "extra": "Benign probe. Confirm impact manually on authorized targets only.",
                     "cvss": 6.1, "rating": "MEDIUM", "cwe": "CWE-79",
                     "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}]
        shots, mode = capture_findings("https://shop.example", findings, emit=print)
        print("gallery:", write_gallery(target="https://shop.example", findings=findings))
        return 0 if shots else 1

    import bugbounty_hunter as bbh
    s = bbh.Scan(a.scan, {"dirs": True, "xss": True, "sqli": True, "cmdi": True})
    s.run()
    shots, mode = capture_findings(a.scan, s.findings, max_shots=a.max, emit=print)
    print("gallery:", write_gallery(target=a.scan, findings=s.findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
