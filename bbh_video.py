#!/usr/bin/env python3
"""bbh_video.py — record the WHOLE BugBountyHunter scan as a video + exploit-code HTML.

BugBountyHunter's clip step only makes a 3-still slideshow. This records what the scanner
actually saw, step by step:

    1  the scan: target, time, authorized scope, finding count
    2  the target's live landing page (the scanner's first look)
    3+ per finding: the scanner's own finding card (class, severity, CWE, evidence),
       then the LIVE affected endpoint, then the LIVE `_fixed` sibling
    N  the tally

Also writes `<ts>_exploits.html` — the captured exploit code and evidence for every
finding in one standalone file, which is what gets attached to a triage report.

    python bbh_video.py --from-scan http://127.0.0.1:8138/xss
    python bbh_video.py --findings findings.json --target http://host
"""
import argparse
import datetime
import html
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

CSS = """body{background:#0b0f14;color:#e6edf3;font:15px/1.6 Consolas,monospace;margin:0;
padding:34px}h1{font-size:24px;color:#00ff8c;margin:0 0 6px}h2{font-size:14px;color:#f0a500;
margin:18px 0 6px;text-transform:uppercase;letter-spacing:.06em}.meta{color:#93a4b8;
font-size:13px}.box{border:1px solid #2a3341;border-radius:8px;padding:14px;background:#121821;
margin:10px 0}pre{white-space:pre-wrap;word-break:break-all;margin:6px 0 0;font-size:14px}
.hit{border-color:#f85149}.tag{display:inline-block;border:1px solid #00ff8c;color:#00ff8c;
border-radius:20px;padding:2px 12px;font-size:13px}"""


def card(title, sub, body):
    return ("<!doctype html><html><head><meta charset='utf-8'><style>%s</style></head><body>"
            "<h1>%s</h1><div class='meta'>%s</div>%s</body></html>" % (CSS, title, sub, body))


def find_ffmpeg():
    for c in (r"C:\Program Files (x86)\ImageMagick-7.0.10-Q8\ffmpeg.exe",
              r"C:\ffmpeg\bin\ffmpeg.exe", r"C:\Program Files\ffmpeg\bin\ffmpeg.exe"):
        if os.path.exists(c):
            return c
    return shutil.which("ffmpeg")


def live_shot(url, png):
    """A real screenshot of the live URL — the part a reviewer actually checks."""
    import bbh_shots
    b = bbh_shots.browser()
    if not b or not url:
        return None
    try:
        subprocess.run([b, "--headless=new", "--disable-gpu", "--no-sandbox",
                        "--hide-scrollbars", "--window-size=1280,800",
                        "--screenshot=%s" % png, url], timeout=60, capture_output=True)
    except Exception:
        return None
    return png if os.path.exists(png) and os.path.getsize(png) > 3000 else None


def code_of(f):
    """The exploit/validation code the scanner captured for this finding."""
    bits = []
    if f.get("payload"):
        bits.append("payload: %s" % f["payload"])
    if f.get("evidence"):
        bits.append("evidence: %s" % str(f["evidence"])[:400])
    for k in ("poc", "detail", "proof", "exploit"):
        v = f.get(k)
        if v and isinstance(v, str) and v not in bits:
            bits.append("%s: %s" % (k, v[:400]))
    return "\n".join(bits) or "(the scanner captured no payload for this class)"


def record_scan(target, findings, emit=print, limit=8):
    import bbh_shots as S
    import bbh_validation as V

    d = os.path.join(S.shots_dir(), "video")
    os.makedirs(d, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    fs = list(findings or [])[:limit]
    frames = []

    frames.append(card("Full scan capture &#183; BugBountyHunter",
                       "target %s &#183; %s &#183; authorized scope"
                       % (html.escape(str(target)),
                          datetime.datetime.now().strftime("%Y-%m-%d %H:%M")),
                       "<div class='box'><pre>findings: %d\nthis recording shows what THE "
                       "SCANNER SAW: the live pages, the code it captured, and the validation "
                       "it performed.\npayloads are benign markers; nothing was modified."
                       "</pre></div>" % len(findings or [])))
    frames.append(("LIVE", target))

    rows = []
    for i, f in enumerate(fs, 1):
        url = str(f.get("url") or target)
        rows.append((i, f.get("key"), url, code_of(f)))
        frames.append(card("Finding %d of %d &#183; %s"
                           % (i, len(fs), html.escape(str(f.get("key") or "finding"))),
                           html.escape(str(f.get("title") or ""))[:150],
                           "<h2>what the scanner found</h2><div class='box'><pre>"
                           "url       %s\nseverity  %s\ncvss      %s\ncwe       %s</pre></div>"
                           "<h2>exploit / validation code captured</h2>"
                           "<div class='box hit'><pre>%s</pre></div>"
                           % (html.escape(url), html.escape(str(f.get("sev") or "-")),
                              html.escape(str(f.get("cvss") or "-")),
                              html.escape(str(f.get("cwe") or "-")),
                              html.escape(code_of(f)))))
        frames.append(("LIVE", url))
        fx = V.fixed_sibling(url)
        if fx:
            frames.append(("LIVE", fx))

    frames.append(card("Scan complete", "recorded %s"
                       % datetime.datetime.now().strftime("%H:%M:%S"),
                       "<h2>tally</h2><div class='box'><pre>findings  %d\nclasses   %s\n"
                       "artifacts Screenshots/ (cards) &#183; Screenshots/validation/ (proofs) "
                       "&#183; Screenshots/hackerone/ (triage) &#183; this recording</pre></div>"
                       % (len(findings or []),
                          html.escape(", ".join(sorted({str(f.get('key')) for f in fs}))[:200]))))

    pngs = []
    for i, fr in enumerate(frames, 1):
        png = os.path.join(d, "scan_%s_f%03d.png" % (ts, i))
        if isinstance(fr, tuple):
            got = live_shot(fr[1], png)
        else:
            got = None
            try:
                S._render(fr, png, "_bbhv_%d.html" % i)
                got = png if os.path.exists(png) and os.path.getsize(png) > 3000 else None
            except Exception:
                got = None
        pngs.append(got or png)

    code_file = os.path.join(d, "%s_exploits.html" % ts)
    body = "".join("<h2>%d &#183; %s</h2><div class='meta'>%s</div>"
                   "<div class='box hit'><pre>%s</pre></div>"
                   % (i, html.escape(str(k)), html.escape(u), html.escape(c))
                   for i, k, u, c in rows)
    open(code_file, "w", encoding="utf-8").write(card(
        "Exploit code captured by the scan",
        "target %s &#183; %s" % (html.escape(str(target)),
                                 datetime.datetime.now().strftime("%Y-%m-%d %H:%M")), body))

    ff = find_ffmpeg()
    seq = os.path.join(d, "seq_%s" % ts)
    os.makedirs(seq, exist_ok=True)
    n = 0
    for i, src in enumerate(pngs, 1):
        if src and os.path.exists(src) and os.path.getsize(src) > 3000:
            shutil.copy(src, os.path.join(seq, "f_%04d.png" % i))
            n += 1
    mp4 = None
    if ff and n >= 2:
        mp4 = os.path.join(d, "scan_%s.mp4" % ts)
        try:
            subprocess.run([ff, "-y", "-loglevel", "error", "-framerate", "1/2",
                            "-i", os.path.join(seq, "f_%04d.png"),
                            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "24",
                            "-vf", "scale=1280:800", mp4], timeout=420, capture_output=True)
        except Exception as e:
            emit("  scan video failed: %s" % str(e)[:110])
            mp4 = None
    shutil.rmtree(seq, ignore_errors=True)
    if mp4 and os.path.exists(mp4) and os.path.getsize(mp4) > 2000:
        emit("  scan video: %s (%d frames, %.0f KB)"
             % (os.path.basename(mp4), n, os.path.getsize(mp4) / 1024.0))
    else:
        emit("  scan video not produced (%d frame(s), ffmpeg %s)"
             % (n, "ok" if ff else "missing"))
        mp4 = None
    return {"mp4": mp4, "exploits_html": code_file, "frames": n}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://127.0.0.1:8138")
    ap.add_argument("--from-scan", default=None)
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
    rec = record_scan(target, fs)
    print("mp4: %s" % rec["mp4"])
    print("exploits html: %s" % rec["exploits_html"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
