"""bbh_report.py — templated, charted, self-contained security reports.

Four designs x four font stacks, six inline SVG charts, and evidence images
embedded as base64 so the HTML file stands alone (no CDN, no missing images,
safe to email or archive). Markdown is written alongside for diffing/tickets.

    themes:  executive | technical | print | neon
    fonts:   system | serif | mono | humanist

    import bbh_report
    bbh_report.write_reports(scan, "bbreport", font="serif",
                             session=recorder)   # writes every theme + .md
"""
import base64
import datetime
import html as _html
import os

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_WEIGHT = {"CRITICAL": 10.0, "HIGH": 7.0, "MEDIUM": 4.0, "LOW": 1.5, "INFO": 0.4}

# --------------------------------------------------------------------------- themes
THEMES = {
    "executive": {
        "label": "Executive — light, business-facing, big numbers",
        "bg": "#f7f8fa", "panel": "#ffffff", "text": "#1b2430", "dim": "#5c6b7a",
        "line": "#e2e7ee", "accent": "#1f6feb", "accent2": "#0b8a5c",
        "head_font": "serif", "radius": "14px", "shadow": "0 1px 3px rgba(16,24,40,.08)",
        "cover_bg": "linear-gradient(135deg,#1f6feb,#0b8a5c)", "cover_text": "#ffffff",
        "chip_text": "#ffffff",
        "sev": {"CRITICAL": "#b42318", "HIGH": "#d92d20", "MEDIUM": "#b54708",
                "LOW": "#175cd3", "INFO": "#475467"},
    },
    "technical": {
        "label": "Technical — dark, dense, engineer-facing",
        "bg": "#0d1117", "panel": "#161b22", "text": "#e6edf3", "dim": "#8b949e",
        "line": "#30363d", "accent": "#58a6ff", "accent2": "#3fb950",
        "head_font": "mono", "radius": "6px", "shadow": "none",
        "cover_bg": "#0d1117", "cover_text": "#e6edf3",
        "chip_text": "#0d1117",
        "sev": {"CRITICAL": "#f85149", "HIGH": "#ff7b72", "MEDIUM": "#d29922",
                "LOW": "#58a6ff", "INFO": "#8b949e"},
    },
    "print": {
        "label": "Print — white, ink-friendly for PDF",
        "bg": "#ffffff", "panel": "#ffffff", "text": "#000000", "dim": "#444444",
        "line": "#bbbbbb", "accent": "#000000", "accent2": "#333333",
        "head_font": "serif", "radius": "0px", "shadow": "none",
        "cover_bg": "#ffffff", "cover_text": "#000000", "chip_text": "#ffffff",
        "sev": {"CRITICAL": "#000000", "HIGH": "#333333", "MEDIUM": "#555555",
                "LOW": "#777777", "INFO": "#999999"},
    },
    "neon": {
        "label": "Neon — dark with accent glow, presentation-friendly",
        "bg": "#0b0f14", "panel": "#121821", "text": "#e6edf3", "dim": "#93a4b8",
        "line": "#242c38", "accent": "#00ff8c", "accent2": "#4da3ff",
        "head_font": "system", "radius": "12px", "shadow": "0 0 24px rgba(0,255,140,.07)",
        "cover_bg": "linear-gradient(135deg,#00ff8c22,#4da3ff22)", "cover_text": "#e6edf3",
        "chip_text": "#0b0f14",
        "sev": {"CRITICAL": "#ff4d4d", "HIGH": "#ff8a5b", "MEDIUM": "#f0c000",
                "LOW": "#4da3ff", "INFO": "#8b949e"},
    },
}

FONTS = {
    "system": {"body": ("-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,"
                        "'Helvetica Neue',Arial,sans-serif"),
               "head": ("'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif"),
               "mono": "'Cascadia Mono',Consolas,'Courier New',monospace"},
    "serif": {"body": "Georgia,'Times New Roman',Times,serif",
              "head": "Georgia,'Times New Roman',Times,serif",
              "mono": "'Cascadia Mono',Consolas,monospace"},
    "mono": {"body": "'Cascadia Mono',Consolas,'Courier New',monospace",
             "head": "'Cascadia Mono',Consolas,monospace",
             "mono": "'Cascadia Mono',Consolas,monospace"},
    "humanist": {"body": "Verdana,Geneva,Tahoma,sans-serif",
                 "head": "'Trebuchet MS',Verdana,sans-serif",
                 "mono": "'Cascadia Mono',Consolas,monospace"},
}

ROADMAP_EFFORT = {"CRITICAL": "Immediate (0-48h)", "HIGH": "This sprint (1-2 weeks)",
                  "MEDIUM": "Next cycle (30 days)", "LOW": "Backlog",
                  "INFO": "Optional / hardening"}


# --------------------------------------------------------------------------- helpers
def _esc(x):
    return _html.escape(str(x if x is not None else ""))


def sev_counts(findings):
    c = {s: 0 for s in SEV_ORDER}
    for f in findings:
        c[f.get("sev", "INFO")] = c.get(f.get("sev", "INFO"), 0) + 1
    return c


def risk_score(findings):
    """0-100 weighted risk. Saturates at 10 findings' worth of weight so a long
    tail of low findings cannot outrank one critical."""
    if not findings:
        return 0.0
    w = sum(SEV_WEIGHT.get(f.get("sev", "INFO"), 0.4) for f in findings)
    return round(min(100.0, w / 30.0 * 100.0), 1)


def categories(findings):
    out = {}
    for f in findings:
        k = f.get("key") or "other"
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def cvss_list(findings):
    return [float(f["cvss"]) for f in findings if f.get("cvss") is not None]


def _sorted_findings(findings):
    return sorted(findings, key=lambda f: SEV_ORDER.index(f.get("sev", "INFO")))


def _b64_image(path, limit=1_200_000):
    try:
        if not path or not os.path.exists(path) or os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as fh:
            return "data:image/png;base64," + base64.b64encode(fh.read()).decode()
    except Exception:
        return None


# --------------------------------------------------------------------------- charts
def svg_donut(counts, size=190):
    total = sum(counts.values())
    if not total:
        return "<p style='color:#888'>No findings</p>"
    r, cx, cy, sw = 62, size / 2, size / 2, 26
    circ = 2 * 3.14159265 * r
    parts, off = [], 0.0
    for s in SEV_ORDER:
        n = counts.get(s, 0)
        if not n:
            continue
        frac = n / total
        col = THEMES["technical"]["sev"][s]
        parts.append(
            "<circle cx='%.1f' cy='%.1f' r='%.1f' fill='none' stroke='%s' stroke-width='%d' "
            "stroke-dasharray='%.2f %.2f' stroke-dashoffset='%.2f' transform='rotate(-90 %.1f %.1f)'/>"
            % (cx, cy, r, col, sw, circ * frac, circ, -circ * off, cx, cy))
        off += frac
    return ("<svg viewBox='0 0 %d %d' width='%d' height='%d' role='img' aria-label='findings by severity'>"
            "%s<text x='%.1f' y='%.1f' text-anchor='middle' font-size='26' font-weight='700' "
            "fill='currentColor'>%d</text>"
            "<text x='%.1f' y='%.1f' text-anchor='middle' font-size='11' fill='currentColor' "
            "opacity='.65'>findings</text></svg>"
            % (size, size, size, size, "".join(parts), cx, cy - 2, total, cx, cy + 16))


def svg_bars(cats, width=430, row=22):
    if not cats:
        return "<p style='color:#888'>No categories</p>"
    items = list(cats.items())[:9]
    mx = max(v for _, v in items) or 1
    h = len(items) * row + 16
    out = []
    for i, (k, v) in enumerate(items):
        y = i * row + 6
        w = max(3, int((v / mx) * (width - 150)))
        out.append("<text x='0' y='%d' font-size='11.5' fill='currentColor' opacity='.8'>%s</text>"
                   % (y + 11, _esc(k)[:26]))
        out.append("<rect x='132' y='%d' width='%d' height='%d' rx='3' fill='url(#gr)'/>"
                   % (y, w, row - 9))
        out.append("<text x='%d' y='%d' font-size='11.5' fill='currentColor' opacity='.8'>%d</text>"
                   % (132 + w + 6, y + 11, v))
    return ("<svg viewBox='0 0 %d %d' width='100%%' height='%d'>"
            "<defs><linearGradient id='gr' x1='0' x2='1'><stop offset='0' stop-color='#1f6feb'/>"
            "<stop offset='1' stop-color='#0b8a5c'/></linearGradient></defs>%s</svg>"
            % (width, h, h, "".join(out)))


def svg_histogram(scores, width=430, height=150):
    buckets = [0] * 10
    for s in scores:
        buckets[min(9, max(0, int(s)))] += 1
    mx = max(buckets) or 1
    bw = (width - 20) / 10.0
    out = []
    for i, n in enumerate(buckets):
        h = int((n / mx) * (height - 40))
        col = "#b42318" if i >= 9 else "#d92d20" if i >= 7 else "#b54708" if i >= 4 else "#175cd3"
        out.append("<rect x='%.1f' y='%d' width='%.1f' height='%d' rx='2' fill='%s'/>"
                   % (10 + i * bw, height - 24 - h, bw - 6, max(1, h), col))
        if n:
            out.append("<text x='%.1f' y='%d' font-size='10' fill='currentColor' opacity='.75'>%d</text>"
                       % (10 + i * bw + (bw - 6) / 2 - 3, height - 28 - h, n))
        out.append("<text x='%.1f' y='%d' font-size='10' fill='currentColor' opacity='.6'>%d</text>"
                   % (10 + i * bw + 2, height - 8, i))
    return ("<svg viewBox='0 0 %d %d' width='100%%' height='%d'>%s</svg>"
            "</svg>" % (width, height, height, "".join(out))).replace("</svg></svg>", "</svg>")


def svg_gauge(score, size=190):
    pct = max(0.0, min(100.0, score)) / 100.0
    r, cx, cy = 64, size / 2, size / 2 + 12
    circ = 3.14159265 * r            # half circle
    col = ("#b42318" if pct >= 0.75 else "#d92d20" if pct >= 0.5 else
           "#b54708" if pct >= 0.3 else "#0b8a5c")
    return ("<svg viewBox='0 0 %d %d' width='%d' height='%d' role='img' aria-label='risk score'>"
            "<path d='M %.1f %.1f A %d %d 0 0 1 %.1f %.1f' fill='none' stroke='currentColor' "
            "stroke-opacity='.18' stroke-width='16' stroke-linecap='round'/>"
            "<path d='M %.1f %.1f A %d %d 0 0 1 %.1f %.1f' fill='none' stroke='%s' stroke-width='16' "
            "stroke-linecap='round' stroke-dasharray='%.1f %.1f'/>"
            "<text x='%.1f' y='%.1f' text-anchor='middle' font-size='30' font-weight='800' "
            "fill='currentColor'>%.1f</text>"
            "<text x='%.1f' y='%.1f' text-anchor='middle' font-size='11.5' fill='currentColor' "
            "opacity='.65'>risk score / 100</text></svg>"
            % (size, size, size, size,
               cx - r, cy, r, r, cx + r, cy,
               cx - r, cy, r, r, cx + r, cy, col, circ * pct, circ,
               cx, cy - 12, score, cx, cy + 14))


def svg_timeline(findings, width=880, row=26):
    if not findings:
        return ""
    out, x0, w = [], 60, width - 130
    for i, f in enumerate(_sorted_findings(findings)):
        y = i * row + 10
        col = THEMES["technical"]["sev"][f.get("sev", "INFO")]
        label = (f.get("key") or "finding")[:34]
        out.append("<line x1='%d' y1='%d' x2='%d' y2='%d' stroke='currentColor' stroke-opacity='.15'/>"
                   % (x0, y, x0 + w, y))
        out.append("<circle cx='%d' cy='%d' r='6' fill='%s'/>" % (x0, y, col))
        out.append("<text x='%d' y='%d' font-size='11.5' fill='currentColor' opacity='.85'>%s</text>"
                   % (x0 + 14, y + 4, _esc(label)))
        if f.get("cvss") is not None:
            out.append("<text x='%d' y='%d' font-size='11' text-anchor='end' fill='currentColor' "
                       "opacity='.7'>CVSS %.1f</text>" % (width - 20, y + 4, float(f["cvss"])))
        out.append("<text x='%d' y='%d' font-size='10.5' fill='%s'>%s</text>"
                   % (width - 120, y + 4, col, f.get("sev", "")))
    return ("<svg viewBox='0 0 %d %d' width='100%%' height='%d'>%s</svg>"
            % (width, len(findings) * row + 20, len(findings) * row + 20, "".join(out)))


# --------------------------------------------------------------------------- html
CSS = """
*{box-sizing:border-box}
body{background:__BG__;color:__TEXT__;font:15px/1.6 __BODY_FONT__;margin:0}
.page{max-width:1080px;margin:0 auto;padding:0 22px 70px}
.cover{background:__COVER_BG__;color:__COVER_TEXT__;padding:46px 34px;border-radius:__RADIUS__;
        margin:0 0 26px;box-shadow:__SHADOW__}
.cover h1{margin:0 0 6px;font:700 30px/1.2 __HEAD_FONT__;letter-spacing:-.3px}
.cover .sub{opacity:.92;font-size:14.5px}
.cover .meta{margin-top:18px;font-size:13px;opacity:.95}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:14px;margin:16px 0}
.card{background:__PANEL__;border:1px solid __LINE__;border-radius:__RADIUS__;padding:16px;box-shadow:__SHADOW__}
.card h3{margin:0 0 10px;font:600 13px/1.3 __HEAD_FONT__;text-transform:uppercase;
          letter-spacing:.07em;color:__DIM__}
.metric{font:800 30px/1 __HEAD_FONT__;margin:0 0 4px}
.metric.small{font-size:21px}
.find{background:__PANEL__;border:1px solid __LINE__;border-left:6px solid __ACCENT__;
       border-radius:__RADIUS__;padding:16px 18px;margin:14px 0;box-shadow:__SHADOW__}
.find h3{margin:0 0 8px;font:650 18px/1.35 __HEAD_FONT__}
.chip{display:inline-block;padding:3px 11px;border-radius:999px;font:700 11.5px/1.6 __BODY_FONT__;
       letter-spacing:.04em;color:__CHIP_TEXT__}
.kv{font-size:13.5px;margin:7px 0}
.kv b{color:__DIM__;font-weight:600}
/* CWE definition blocks (cwe_catalog.render_html) */
.cwedef{margin:9px 0 4px}
.cwedef .box{border:1px solid __LINE__;border-radius:8px;padding:11px 13px;background:__PANEL__}
.cwehead{font-size:14px;margin-bottom:2px}
.cwemeta{color:__DIM__;font-size:11.5px;margin-top:4px;word-break:break-word}
.cweext{color:__DIM__;font-size:12.5px}
.cwemit{font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;color:__DIM__;margin-top:8px}
.cwedef ul{margin:5px 0 0 18px;padding:0}
.cwedef li{font-size:12.5px;margin:3px 0}
code,pre{font:12.5px/1.5 __MONO_FONT__;background:rgba(127,127,127,.13);border-radius:5px;
          padding:1px 5px;word-break:break-all}
pre{padding:11px;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th,td{text-align:left;padding:8px 9px;border-bottom:1px solid __LINE__;vertical-align:top}
th{color:__DIM__;font:600 11.5px/1.4 __HEAD_FONT__;text-transform:uppercase;letter-spacing:.06em}
a{color:__ACCENT__}
img.shot{width:100%;max-width:860px;border:1px solid __LINE__;border-radius:__RADIUS__;margin-top:8px;
          background:#000}
h2{font:700 21px/1.3 __HEAD_FONT__;margin:34px 0 10px;padding-bottom:7px;
    border-bottom:2px solid __ACCENT__}
h3.sec{font:600 15px/1.4 __HEAD_FONT__;margin:22px 0 8px;color:__DIM__}
.flex{display:flex;gap:20px;flex-wrap:wrap;align-items:center}
.note{background:rgba(127,127,127,.08);border-left:4px solid __ACCENT2__;padding:11px 14px;
       border-radius:__RADIUS__;font-size:13.5px}
footer{margin-top:40px;color:__DIM__;font-size:12.5px;text-align:center}
@media print{.card,.find{break-inside:avoid} .cover{break-after:page}}
"""


def render_html(scan, theme="executive", font="system", embed_images=True, session=None,
                raw_log=None):
    t = THEMES.get(theme, THEMES["executive"])
    fo = FONTS.get(font, FONTS["system"])
    findings = list(getattr(scan, "findings", []) or [])
    target = getattr(scan, "base", None) or getattr(scan, "path", "?")
    counts = sev_counts(findings)
    score = risk_score(findings)
    cats = categories(findings)
    cvs = cvss_list(findings)
    graded = [f for f in findings if f.get("cvss") is not None]
    # placeholder replacement, NOT str.format: CSS is full of literal braces and
    # format() would treat every one of them as a field (this bit me twice).
    css = CSS
    for token, val in (("__BG__", t["bg"]), ("__PANEL__", t["panel"]), ("__TEXT__", t["text"]),
                       ("__DIM__", t["dim"]), ("__LINE__", t["line"]), ("__ACCENT2__", t["accent2"]),
                       ("__ACCENT__", t["accent"]), ("__RADIUS__", t["radius"]),
                       ("__SHADOW__", t["shadow"]), ("__COVER_BG__", t["cover_bg"]),
                       ("__COVER_TEXT__", t["cover_text"]), ("__CHIP_TEXT__", t["chip_text"]),
                       ("__BODY_FONT__", fo["body"]), ("__HEAD_FONT__", fo["head"]),
                       ("__MONO_FONT__", fo["mono"])):
        css = css.replace(token, val)

    # ---- finding cards ----
    cards = []
    for i, f in enumerate(_sorted_findings(findings), 1):
        sev = f.get("sev", "INFO")
        col = t["sev"].get(sev, t["dim"])
        bits = []
        if f.get("cvss") is not None:
            bits.append("<span class='chip' style='background:%s'>CVSS %.1f %s</span>"
                        % (col, float(f["cvss"]), _esc(f.get("rating", ""))))
        bits.append("<span class='chip' style='background:%s'>%s</span>" % (col, _esc(sev)))
        if f.get("confidence"):
            bits.append("<span class='chip' style='background:%s'>%s</span>"
                        % (t["accent2"], _esc(f["confidence"])))
        rows = ["<div class='find' style='border-left-color:%s'>" % col,
                "<h3>%d. %s</h3>" % (i, _esc(f.get("title", f.get("key")))), " ".join(bits)]
        rows.append("<div class='kv'><b>URL</b> <code>%s</code></div>" % _esc(f.get("url", "?")))
        if f.get("where"):
            rows.append("<div class='kv'><b>Where</b> %s</div>" % _esc(f["where"]))
        if _cwe_of(f):
            cid = _cwe_of(f)
            n = str(cid).split("-")[-1]
            rows.append("<div class='kv'><b>CWE</b> <a href='https://cwe.mitre.org/data/definitions/%s.html'>%s</a></div>"
                        % (_esc(n), _esc(cid)))
            rows.append("<div class='cwedef'>%s</div>" % _cwe_def(cid))
        if f.get("vector"):
            rows.append("<div class='kv'><b>CVSS vector</b> <code>%s</code></div>" % _esc(f["vector"]))
        if f.get("evidence"):
            rows.append("<div class='kv'><b>Evidence</b></div><pre>%s</pre>" % _esc(f["evidence"]))
        if f.get("path"):
            rows.append("<div class='kv'><b>How it is exploited</b> %s</div>" % _esc(f["path"]))
        if f.get("extra"):
            rows.append("<div class='kv'><b>Note</b> %s</div>" % _esc(f["extra"]))
        if f.get("fix"):
            rows.append("<div class='kv'><b>Fix</b> %s</div>" % _esc(f["fix"]))
        shot = f.get("proof")
        if embed_images and shot:
            uri = _b64_image(shot)
            if uri:
                rows.append("<img class='shot' alt='evidence capture' src='%s'>" % uri)
            else:
                rows.append("<div class='kv'><b>Capture</b> <code>%s</code></div>" % _esc(shot))
        elif shot:
            rows.append("<div class='kv'><b>Capture</b> <code>%s</code></div>" % _esc(shot))
        rows.append("</div>")
        cards.append("".join(rows))

    # ---- roadmap + session tables ----
    road = ["<table><tr><th>#</th><th>Priority</th><th>Finding</th><th>Severity</th>"
            "<th>Target</th></tr>"]
    for i, f in enumerate(_sorted_findings(findings), 1):
        road.append("<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                    % (i, _esc(ROADMAP_EFFORT.get(f.get("sev", "INFO"), "")),
                       _esc(f.get("title", f.get("key"))), _esc(f.get("sev")),
                       _esc(f.get("fix", "")[:90])))
    road.append("</table>")

    sess = ""
    if session is not None:
        try:
            man = session.summary()
            rows = ["<table><tr><th>#</th><th>Kind</th><th>URL / label</th><th>File</th></tr>"]
            for e in session.entries:
                rows.append("<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td><code>%s</code></td></tr>"
                            % (e["index"], _esc(e["kind"]), _esc(e["url"])[:120], _esc(e["file"])))
            rows.append("</table>")
            clip = ("<div class='kv'><b>Clip</b> <code>%s</code></div>"
                    % _esc(os.path.basename(man["clip"]))) if man.get("clip") else \
                   "<div class='kv'><b>Clip</b> not produced (ffmpeg unavailable)</div>"
            sess = ("<h2>Evidence session</h2><div class='note'>Every capture is a render of a URL "
                    "the scanner requested — no screen recording of the operator's machine, and no "
                    "user data. Markers are benign.</div>%s<div class='kv'><b>Folder</b> "
                    "<code>%s</code></div>%s" % (clip, _esc(man["dir"]), "".join(rows)))
        except Exception as e:
            sess = "<h2>Evidence session</h2><p>unavailable (%s)</p>" % _esc(str(e)[:120])

    log_html = ""
    if raw_log:
        tail = "\n".join(str(x) for x in list(raw_log)[-60:])
        log_html = "<h2>Appendix — raw scan log (tail)</h2><pre>%s</pre>" % _esc(tail)

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    top = [f for f in _sorted_findings(findings) if f.get("sev") in ("CRITICAL", "HIGH")]
    summary_bits = []
    if counts.get("CRITICAL"):
        summary_bits.append("%d critical issue(s) require immediate action" % counts["CRITICAL"])
    if counts.get("HIGH"):
        summary_bits.append("%d high-severity issue(s) should be scheduled this sprint" % counts["HIGH"])
    if not summary_bits:
        summary_bits.append("No critical or high-severity issues were identified in this scan")
    summary_bits.append("weighted risk score is %.1f/100 across %d finding(s)" % (score, len(findings)))
    if graded:
        summary_bits.append("highest single CVSS v3.1 score is %.1f" % max(cvs))

    pieces = [
        "<!doctype html><html lang='en'><head>"
        "<!-- gc-theme -->"
        "<link rel=\"stylesheet\" href=\"gc-theme.css\">"
        "<meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>%s — security report (%s)</title>" % (_esc(target), _esc(theme)),
        "<style>%s</style></head><body><div class='page'>" % css,
        "<div class='cover'><h1>Security Assessment Report</h1>",
        "<div class='sub'>%s</div>" % _esc(target),
        "<div class='meta'><b>Generated</b> %s &nbsp;·&nbsp; <b>Template</b> %s &nbsp;·&nbsp; "
        "<b>Font</b> %s &nbsp;·&nbsp; <b>Findings</b> %d</div>"
        % (_esc(now), _esc(theme), _esc(font), len(findings)),
        "<div class='meta'>Testing was performed against systems the operator is authorized to "
        "assess. All checks are read-only, benign probes; nothing was exploited or modified.</div></div>",

        "<h2>Executive summary</h2><div class='grid'>",
        "<div class='card'><h3>Findings</h3><div class='metric'>%d</div>"
        "<div>%d critical · %d high · %d medium · %d low</div></div>"
        % (len(findings), counts.get("CRITICAL", 0), counts.get("HIGH", 0),
           counts.get("MEDIUM", 0), counts.get("LOW", 0)),
        "<div class='card'><h3>Weighted risk</h3><div class='metric'>%.1f</div>"
        "<div>out of 100</div></div>" % score,
        "<div class='card'><h3>Highest CVSS</h3><div class='metric'>%s</div>"
        "<div>CVSS v3.1 base</div></div>" % ("%.1f" % max(cvs) if cvs else "—"),
        "<div class='card'><h3>Evidence captures</h3><div class='metric'>%d</div>"
        "<div>stills%s</div></div>"
        % (len(session.entries) if session is not None and hasattr(session, "entries") else 0,
           " + clip" if session is not None and getattr(session, "clip", None) else ""),
        "</div>",
        "<div class='note'>%s.</div>" % " · ".join(summary_bits),
        "<div class='grid'>",
        "<div class='card'><h3>By severity</h3><div class='flex'>%s%s</div></div>"
        % (svg_donut(counts), svg_gauge(score)),
        "<div class='card'><h3>By category</h3>%s</div>" % svg_bars(cats),
        "</div>",
        "<div class='card'><h3>CVSS score distribution</h3>%s</div>" % svg_histogram(cvs),
    ]
    if top:
        pieces.append("<h2>Top risks</h2><table><tr><th>Severity</th><th>Issue</th>"
                      "<th>CVSS</th><th>URL</th></tr>")
        for f in top[:10]:
            pieces.append("<tr><td class='chip' style='background:%s'>%s</td><td>%s</td>"
                          "<td>%s</td><td><code>%s</code></td></tr>"
                          % (t["sev"].get(f.get("sev"), t["dim"]), _esc(f.get("sev")),
                             _esc(f.get("title", f.get("key"))),
                             ("%.1f" % float(f["cvss"])) if f.get("cvss") is not None else "—",
                             _esc(f.get("url", ""))[:110]))
        pieces.append("</table>")
    pieces.append("<h2>Methodology</h2><p>Probes are read-only and benign: response-header and "
                  "cookie review, TLS/transport checks, benign reflection and error probes, "
                  "path and content-type discovery, and static review of any supplied source, "
                  "binary or APK. Findings are indicators for human confirmation; no exploit "
                  "was executed and no data was modified or extracted.</p>")
    pieces.append("<h2>Findings in detail</h2>")
    pieces.append("".join(cards) or "<p>No findings were recorded.</p>")
    pieces.append(_cwe_appendix(findings))
    if findings:
        pieces.append("<h2>Remediation roadmap</h2>%s" % "".join(road))
        pieces.append("<h2>Finding timeline</h2><div class='card'>%s</div>" % svg_timeline(findings))
    pieces.append(sess)
    pieces.append(log_html)
    pieces.append("<footer>Generated by BugBountyHunter · template <b>%s</b> · font <b>%s</b> · "
                  "%s<br>Indicators only — confirm every item before acting. Authorized targets only."
                  "</footer></div></body></html>" % (_esc(theme), _esc(font), _esc(now)))
    return "".join(pieces)


# --------------------------------------------------------------------------- CWE
def _cwe_of(f):
    """The CWE id for a finding. Findings don't carry one — the scanner keeps them in its
    module-level CWE map keyed by finding key — so resolve it here (a report that silently
    shows no weakness class is worse than no report)."""
    c = (f or {}).get("cwe")
    if c:
        return c
    try:
        import bugbounty_hunter as bbh
        return (getattr(bbh, "CWE", {}) or {}).get(f.get("key"))
    except Exception:
        return None


def _cwe_def(cwe):
    """MITRE's own definition of this weakness class (bundled catalog, offline-safe)."""
    if not cwe:
        return ""
    try:
        import cwe_catalog
        return cwe_catalog.render_html(cwe)
    except Exception as e:
        return ("<div class='result'>CWE definition unavailable (%s) — see "
                "https://cwe.mitre.org/</div>" % _esc(str(e)[:90]))


def _cwe_ids(findings):
    seen = []
    for f in (findings or []):
        c = _cwe_of(f)
        if c and c not in seen:
            seen.append(c)
    return seen


def _cwe_appendix(findings):
    """Every distinct CWE in this scan, defined once (HTML)."""
    ids = _cwe_ids(findings)
    if not ids:
        return ""
    try:
        import cwe_catalog
        src = (cwe_catalog.load() or {}).get("_source", "MITRE CWE catalogue")
    except Exception:
        return ""
    parts = ["<h2>CWE reference — what each weakness class means</h2>",
             "<p>Definitions are quoted from MITRE's CWE catalogue (<b>%s</b>). The weakness id "
             "on each finding above is the scanner's classification of what it observed; the "
             "definition says what that class of weakness is, why it matters, and how it is "
             "normally fixed.</p>" % _esc(src)]
    for c in ids:
        parts.append(_cwe_def(c))
    return "".join(parts)


def _cwe_appendix_md(findings):
    """Same appendix in markdown."""
    ids = _cwe_ids(findings)
    if not ids:
        return ""
    try:
        import cwe_catalog
    except Exception:
        return ""
    out = ["## CWE reference — what each weakness class means", "",
           "Definitions quoted from MITRE's CWE catalogue (%s)."
           % (cwe_catalog.load() or {}).get("_source", "MITRE"), ""]
    for c in ids:
        out += ["### %s" % c, "", "```", cwe_catalog.render_text(c), "```", ""]
    return "\n".join(out)


# --------------------------------------------------------------------------- markdown
def render_md(scan, session=None):
    findings = list(getattr(scan, "findings", []) or [])
    target = getattr(scan, "base", None) or getattr(scan, "path", "?")
    counts = sev_counts(findings)
    cats = categories(findings)
    cvs = cvss_list(findings)
    out = ["# Security Assessment Report", "",
           "**Target:** `%s`  " % target,
           "**Generated:** %s  " % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
           "**Findings:** %d (critical %d · high %d · medium %d · low %d)  "
           % (len(findings), counts.get("CRITICAL", 0), counts.get("HIGH", 0),
              counts.get("MEDIUM", 0), counts.get("LOW", 0)),
           "**Weighted risk:** %.1f/100  " % risk_score(findings),
           "**Highest CVSS:** %s" % (("%.1f" % max(cvs)) if cvs else "—"), "",
           "> Authorized testing only. Every check is a read-only benign probe; nothing was "
           "exploited or modified.", "",
           "## Severity summary", "", "| Severity | Count |", "|---|---|"]
    for s in SEV_ORDER:
        if counts.get(s):
            out.append("| %s | %d |" % (s, counts[s]))
    if cats:
        out += ["", "## Categories", "", "| Category | Count |", "|---|---|"]
        for k, v in cats.items():
            out.append("| `%s` | %d |" % (k, v))
    out += ["", "## Findings", ""]
    for i, f in enumerate(_sorted_findings(findings), 1):
        out.append("### %d. [%s] %s" % (i, f.get("sev"), f.get("title", f.get("key"))))
        out.append("- **URL:** `%s`" % f.get("url", "?"))
        if f.get("cvss") is not None:
            out.append("- **CVSS v3.1:** %.1f %s (`%s`)" % (float(f["cvss"]), f.get("rating", ""),
                                                           f.get("vector", "")))
        if _cwe_of(f):
            out.append("- **CWE:** %s" % _cwe_of(f))
        if f.get("confidence"):
            out.append("- **Confidence:** %s" % f["confidence"])
        if f.get("evidence"):
            out.append("- **Evidence:** `%s`" % str(f["evidence"])[:300])
        if f.get("where"):
            out.append("- **Where:** %s" % f["where"])
        if f.get("extra"):
            out.append("- **Note:** %s" % f["extra"])
        if f.get("fix"):
            out.append("- **Fix:** %s" % f["fix"])
        if f.get("proof"):
            out.append("- **Evidence capture:** `%s`" % f["proof"])
        out.append("")
    if findings:
        out += ["## Remediation roadmap", "", "| # | Priority | Finding | Severity |",
                "|---|---|---|---|"]
        for i, f in enumerate(_sorted_findings(findings), 1):
            out.append("| %d | %s | %s | %s |" % (i, ROADMAP_EFFORT.get(f.get("sev", "INFO"), ""),
                                                  f.get("title", f.get("key")), f.get("sev")))
        out.append("")
    if session is not None:
        try:
            man = session.summary()
            out += ["## Evidence session", "",
                    "Folder: `%s`  " % man["dir"],
                    "Clip: `%s`  " % (man.get("clip") or "not produced"),
                    "Captures: %d" % man["captures"], "",
                    "| # | Kind | URL | File |", "|---|---|---|---|"]
            for e in session.entries:
                out.append("| %s | %s | `%s` | `%s` |" % (e["index"], e["kind"],
                                                          str(e["url"])[:90], e["file"]))
            out.append("")
        except Exception:
            pass
    out += [_cwe_appendix_md(findings), ""]
    out += ["---", "",
            "Findings are indicators for human confirmation. Confirm each item before acting; "
            "no exploitation was performed.", ""]
    return "\n".join(out)


# --------------------------------------------------------------------------- write
def write_finding_reports(scan, out_dir=None, theme="executive", font="system",
                          embed_images=True, session=None, emit=print):
    """Write ONE report PER FINDING for a full scan.

    A full scan produces a findings list, but the report someone actually acts on is
    per-vulnerability — attached, emailed, or filed on its own. Each finding therefore gets a
    standalone report in the same design system as the combined one, with only that finding
    in it. Returns [paths].
    """
    import copy
    import re as _re
    try:
        import bbh_shots
        base_dir = bbh_shots.shots_dir()
    except Exception:
        base_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Screenshots")
    out_dir = out_dir or os.path.join(base_dir, "reports")
    os.makedirs(out_dir, exist_ok=True)

    findings = _sorted_findings(getattr(scan, "findings", []) or [])
    written = []
    for i, f in enumerate(findings, 1):
        key = _re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
        base = os.path.join(out_dir, "finding_%02d_%s" % (i, key))
        one = copy.copy(scan)          # same class, same metadata, ONE finding
        one.findings = [f]
        try:
            with open(base + ".md", "w", encoding="utf-8") as fh:
                fh.write(render_md(one, session=session))
            html = render_html(one, theme=theme, font=font, embed_images=embed_images,
                               session=session)
            with open(base + ".html", "w", encoding="utf-8") as fh:
                fh.write(html)
            written += [base + ".md", base + ".html"]
        except Exception as e:
            emit("per-finding report failed for %s: %s" % (key, str(e)[:120]))

    idx = os.path.join(out_dir, "README.txt")
    with open(idx, "w", encoding="utf-8") as fh:
        fh.write("Individual reports — ONE FINDING PER REPORT\n\n"
                 "A full scan writes one report per finding here, so each vulnerability can be\n"
                 "sent, attached or filed on its own. The combined report for the whole scan is\n"
                 "`bbreport.<theme>.html` / `bbreport.md` in the scan folder.\n\n")
        for i, f in enumerate(findings, 1):
            key = _re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
            fh.write("%-34s %-9s %s\n" % ("finding_%02d_%s.html" % (i, key),
                                          f.get("sev") or "", (f.get("title") or "")[:58]))
    written.append(idx)
    if written:
        emit("Individual reports: %d finding(s) -> %s" % (len(findings), out_dir))
    return written


def write_reports(scan, out_base, themes=None, font="system", session=None,
                  embed_images=True, raw_log=None, emit=print):
    """Write the markdown report plus one HTML file per theme.

    Returns (md_path, [html_paths])."""
    themes = list(themes) if themes else list(THEMES.keys())
    os.makedirs(os.path.dirname(os.path.abspath(out_base)) or ".", exist_ok=True)
    md = render_md(scan, session=session)
    md_path = out_base + ".md"
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md)
    html_paths = []
    for th in themes:
        p = "%s.%s.html" % (out_base, th)
        with open(p, "w", encoding="utf-8") as f:
            f.write(render_html(scan, theme=th, font=font, embed_images=embed_images,
                                session=session, raw_log=raw_log))
        html_paths.append(p)
        emit("report: %s" % p)
    emit("report: %s" % md_path)
    # A full scan ALSO yields a report per finding — that is the unit a human acts on.
    try:
        write_finding_reports(scan, theme=themes[0] if themes else "executive", font=font,
                              embed_images=embed_images, session=session, emit=emit)
    except Exception as e:
        emit("individual reports unavailable: %s" % str(e)[:140])
    return md_path, html_paths
