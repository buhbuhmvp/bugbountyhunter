"""bbh_capture.py — session capture for BugBountyHunter.

Records what the SCAN sees, never the user's screen:

  * stills — headless Chrome renders each URL the scan visits/tests and saves a
    PNG. No desktop, window, or personal data is ever photographed.
  * clip  — the stills are compiled into a short MP4 "video of the scan" with
    captions naming each URL, so a reviewer can watch the pages the scanner
    actually saw in order.
  * manifest.json — every capture indexed against the URL, the finding key and
    the run, so the report can reference evidence precisely.

Everything lands in one per-run folder:

    sessions/run_YYYYMMDD_HHMMSS/
        shots/NNN_<slug>.png
        frames/NNN.png            (numbered copies used for the clip)
        scan.mp4
        manifest.json

Benign capture only: a page render plus a visible marker for reflection proof.
Nothing is exploited, submitted, or modified.
"""
import datetime
import json
import os
import random
import re
import shutil
import subprocess

CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome",
]
FFMPEG_CANDIDATES = [
    r"C:\Program Files (x86)\ImageMagick-7.0.10-Q8\ffmpeg.exe",
    r"C:\ffmpeg\bin\ffmpeg.exe",
    "ffmpeg",
]
FONT_CANDIDATES = [
    r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\segoeui.ttf",
    r"C:\Windows\Fonts\consola.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
]


def find_browser():
    env = os.environ.get("CHROME_BIN")
    if env and os.path.exists(env):
        return env
    for c in CHROME_CANDIDATES:
        if os.path.exists(c):
            return c
        if "/" in c and shutil.which(c):
            return c
    return None


def find_ffmpeg():
    for c in FFMPEG_CANDIDATES:
        if os.path.isfile(c) or shutil.which(c):
            return c
    return None


def find_font():
    for c in FONT_CANDIDATES:
        if os.path.isfile(c):
            return c
    return None


def _slugify(s, n=44):
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", str(s or ""))[:n].strip("_")
    return s or "page"


class SessionRecorder:
    """Per-run capture folder with stills, a compiled clip and a manifest."""

    def __init__(self, target, root=None, emit=print, want_video=True,
                 shot_limit=40, clip_seconds_per_frame=2.5):
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        base = root or os.path.join(os.path.dirname(os.path.abspath(__file__)), "sessions")
        self.dir = os.path.join(base, "run_%s" % stamp)
        self.shots_dir = os.path.join(self.dir, "shots")
        self.frames_dir = os.path.join(self.dir, "frames")
        os.makedirs(self.shots_dir, exist_ok=True)
        os.makedirs(self.frames_dir, exist_ok=True)
        self.target = target
        self.emit = emit
        self.want_video = want_video
        self.shot_limit = shot_limit
        self.clip_seconds_per_frame = clip_seconds_per_frame
        self.browser = find_browser()
        self.entries = []
        self.clip = None
        self.started = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._n = 0

    # ------------------------------------------------------------------ stills
    def _render(self, url, out_png, window="1360x920", timeout=40):
        if not self.browser:
            return None
        try:
            subprocess.run([self.browser, "--headless=new", "--disable-gpu",
                            "--no-sandbox", "--hide-scrollbars",
                            "--window-size=%s" % window,
                            "--screenshot=%s" % out_png, url],
                           timeout=timeout, capture_output=True)
        except Exception:
            pass
        if os.path.exists(out_png) and os.path.getsize(out_png) > 3000:
            return out_png
        return None

    def capture(self, url, label="", kind="page", finding_key="", marker="", index=None):
        """Screenshot one URL (what the scanner saw) and index it."""
        if not self.browser:
            return None
        if self._n >= self.shot_limit and kind == "page":
            return None
        self._n += 1
        idx = self._n if index is None else index
        name = "%03d_%s_%s.png" % (idx, kind, _slugify(label or url))
        png = os.path.join(self.shots_dir, name)
        got = self._render(url, png)
        if not got:
            self.emit("capture: no render for %s" % url[:90])
            return None
        frame = os.path.join(self.frames_dir, "%03d.png" % idx)
        try:
            shutil.copyfile(got, frame)
        except Exception:
            frame = got
        self.entries.append({
            "index": idx, "kind": kind, "label": label or url,
            "url": url, "file": os.path.relpath(got, self.dir).replace("\\", "/"),
            "frame": frame, "finding_key": finding_key, "marker": marker,
            "captured": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "bytes": os.path.getsize(got),
        })
        self.emit("capture: %s [%s]" % (name, kind))
        return got

    def demo_url(self, finding):
        """Benign visible marker for a reflected-input finding: only renders if
        the page really echoes input unescaped. No exploitation."""
        import urllib.parse
        u = finding.get("url") or ""
        pu = urllib.parse.urlparse(u)
        if not pu.query:
            return None, ""
        params = urllib.parse.parse_qs(pu.query)
        pn = list(params.keys())[-1]
        marker = "BBH-PROOF-%d" % random.randint(1000, 9999)
        val = ("<div style='position:fixed;top:0;left:0;right:0;bottom:0;background:#d00;"
               "color:#fff;font:bold 60px sans-serif;display:flex;align-items:center;"
               "justify-content:center;z-index:99999'>%s</div>" % marker)
        params[pn] = [val]
        nq = urllib.parse.urlencode(params, doseq=True)
        return urllib.parse.urlunparse((pu.scheme, pu.netloc, pu.path, "", nq, "")), marker

    def capture_findings(self, findings):
        """Still per exploitable finding, with a marker for reflection cases."""
        shots = []
        for f in findings or []:
            if "cvss" not in f:
                continue
            url, marker = f.get("url"), ""
            if f.get("key") == "xss_reflect":
                built, marker = self.demo_url(f)
                if built:
                    url = built
            png = self.capture(url, label="%s_%s" % (f.get("key"), _slugify(f.get("url", ""), 24)),
                               kind="finding", finding_key=f.get("key", ""), marker=marker)
            if png:
                f["proof"] = png
                f["proof_marker"] = marker
                f["proof_rel"] = os.path.relpath(png, self.dir).replace("\\", "/")
                shots.append(png)
        return shots

    def capture_pages(self, pages):
        """Still for each discovered page (the crawl view of the scan)."""
        shots = []
        for p in pages or []:
            url = p if isinstance(p, str) else p.get("url")
            if not url:
                continue
            png = self.capture(url, label=url, kind="page")
            if png:
                shots.append(png)
        return shots

    # -------------------------------------------------------------------- clip
    def _build_sequence(self):
        """Contiguous numbered copies (ffmpeg's image2 demuxer needs no gaps,
        even when a capture failed part-way through)."""
        seq = os.path.join(self.dir, "seq")
        os.makedirs(seq, exist_ok=True)
        n = 0
        for e in sorted(self.entries, key=lambda x: x["index"]):
            if not os.path.exists(e["frame"]):
                continue
            n += 1
            dst = os.path.join(seq, "f_%04d.png" % n)
            try:
                shutil.copyfile(e["frame"], dst)
            except Exception:
                continue
            cap = e["label"] or e["url"]
            if e["kind"] == "finding":
                cap = "FINDING: %s — %s" % (e.get("finding_key", ""), e["url"])
            with open(os.path.join(self.dir, "cap_%04d.txt" % n), "w", encoding="utf-8") as fh:
                fh.write(str(cap)[:110])
        return n

    def make_clip(self, name="scan.mp4"):
        """Compile the stills into a short MP4 of what the scan saw.

        Uses ffmpeg's image2 sequence (`-framerate 1/SEC`) because the concat
        demuxer silently produces zero frames for stills. Captions naming each
        URL are burned in when libfreetype is available; if that filter fails the
        plain slideshow is produced instead. Falls back to keeping stills only if
        ffmpeg is missing or produces nothing usable.
        """
        if not self.want_video or not self.entries:
            return None
        ff = find_ffmpeg()
        if not ff:
            self.emit("clip: ffmpeg not found — stills kept, no video produced")
            return None
        n = self._build_sequence()
        if not n:
            return None
        out = name   # relative: ffmpeg runs with cwd=session dir (drive letters
                     # in concat/filter paths are unreliable in this build)
        base_in = ["-y", "-framerate", "1/%.3f" % self.clip_seconds_per_frame,
                   "-start_number", "1", "-i", "seq/f_%04d.png"]
        tail = ["-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "12", out]
        font = find_font()
        attempts = []
        if font and n <= 30:
            dt = []
            for i in range(1, n + 1):
                t0 = (i - 1) * self.clip_seconds_per_frame
                t1 = i * self.clip_seconds_per_frame
                dt.append("drawtext=fontfile='%s':textfile='cap_%04d.txt':"
                          "enable='between(t,%.2f,%.2f)':x=18:y=18:fontsize=19:"
                          "fontcolor=white:box=1:boxcolor=black@0.6:boxborderw=7"
                          % (font.replace("\\", "/").replace(":", r"\:"), i, t0, t1))
            attempts.append(["-vf", "fps=12,scale=1280:-2," + ",".join(dt)])
        attempts.append(["-vf", "fps=12,scale=1280:-2"])
        for extra in attempts:
            try:
                subprocess.run([ff] + base_in + extra + tail, timeout=300,
                               capture_output=True, cwd=self.dir)
            except Exception:
                continue
            full = os.path.join(self.dir, out)
            if os.path.exists(full) and os.path.getsize(full) > 20000:
                self.clip = full
                self.emit("clip: %s (%.2f MB, %d stills × %.1fs)"
                          % (name, os.path.getsize(full) / 1048576.0, n,
                             self.clip_seconds_per_frame))
                shutil.rmtree(os.path.join(self.dir, "seq"), ignore_errors=True)
                return full
        self.emit("clip: ffmpeg produced nothing usable; stills are intact")
        return None

    # ---------------------------------------------------------------- manifest
    def save_manifest(self, extra=None):
        data = {
            "target": self.target, "started": self.started,
            "finished": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "BugBountyHunter session recorder",
            "browser": self.browser or "not found",
            "ffmpeg": find_ffmpeg() or "not found",
            "clip": os.path.relpath(self.clip, self.dir).replace("\\", "/") if self.clip else "",
            "captures": self.entries,
            "note": ("Every image is a render of a URL the scanner requested — no screen "
                     "capture, no user data. Benign markers only."),
        }
        if extra:
            data.update(extra)
        p = os.path.join(self.dir, "manifest.json")
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return p

    def summary(self):
        kinds = {}
        for e in self.entries:
            kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        return {"dir": self.dir, "captures": len(self.entries), "by_kind": kinds,
                "clip": self.clip or "", "browser": self.browser or "none"}
