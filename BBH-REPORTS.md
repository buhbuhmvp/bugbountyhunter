# BugBountyHunter — evidence capture and report templates

## What gets captured (and what never does)

Capture renders **what the scanner saw** — the URLs it actually requested — with
headless Chrome. It never photographs your desktop, never records your screen,
and never touches personal data. Markers are benign (a visible
`BBH-PROOF-nnnn` banner that only appears if a page genuinely echoes input).

Each run gets its own folder:

```
sessions/run_YYYYMMDD_HHMMSS/
    shots/001_page_https_example.com.png     stills, numbered, named by URL
    shots/002_finding_xss_reflect_....png
    frames/001.png                            numbered copies used for the clip
    scan.mp4                                  the clip: a walkthrough of the scan
    manifest.json                             index: url ↔ file ↔ finding ↔ time
```

- **Stills** — one per finding URL, plus the target and each discovered page.
- **Clip** — the stills compiled with ffmpeg into `scan.mp4`, each page held for
  a couple of seconds so a reviewer can watch the scan in order. A caption is
  burned in when a system font is available; if ffmpeg rejects the filter the
  plain cut is produced instead, so a clip always comes out when ffmpeg exists.
- **If ffmpeg is missing** the stills and manifest are still written and the log
  says so plainly — no silent gap.

## Reports

Every run writes:

- `<base>.md` — detailed markdown (tickets, diffs, PR descriptions)
- `<base>.executive.html` — light, business-facing, big numbers
- `<base>.technical.html` — dark, dense, engineer-facing
- `<base>.print.html` — white, ink-friendly for PDF (no heavy fills)
- `<base>.neon.html` — dark with accent glow, presentation-friendly

The HTML is **self-contained**: charts are inline SVG and evidence images are
embedded as base64, so the file can be emailed, archived or opened offline with
nothing missing and no CDN calls.

### Templates

| Template | Look | Best for |
|---|---|---|
| `executive` | Light, serif headings, gradient cover, metric cards | Client/stakeholder delivery |
| `technical` | Dark, monospace headings, dense tables | Engineering triage |
| `print` | White, black text, no shadows, page-break aware | PDF / printing / signing |
| `neon` | Dark, accent green/blue, glow | Demos and presentations |

### Fonts

`system` (default) · `serif` · `mono` · `humanist` — all system stacks, no web
fonts to fetch.

### Charts (inline SVG, no JavaScript)

- **Severity donut** — share of findings by severity
- **Risk gauge** — weighted 0-100 score (criticals dominate, low findings can't
  outrank them)
- **Category bars** — findings by issue class
- **CVSS histogram** — distribution of base scores 0-9+
- **Finding timeline** — every finding in order, coloured by severity
- **Metric cards** — counts, weighted risk, highest CVSS, evidence captured

### Report contents

1. Cover — target, date, template/font, finding count, authorization statement
2. Executive summary — metric cards, charts, plain-language risk sentence
3. Top risks — the critical/high items in one table
4. Methodology — what was probed and, importantly, what was *not* done
5. Findings in detail — severity, CVSS score + vector, CWE, URL, evidence,
   attack path, note, fix, and the embedded evidence image
6. Remediation roadmap — priority, target window per severity
7. Finding timeline
8. Evidence session — every still, the clip, and the folder path
9. Appendix — raw scan log tail
10. Footer — indicators-only warning

## Usage

GUI: tick **Capture proof shots (+demo video)**, then **Save report** — all four
templates are written next to the chosen filename.

CLI:

```bash
# scan + full session capture + every template
python bugbounty_hunter.py cli http://target/ --proof --template all --font serif

# one template only, no video
python bugbounty_hunter.py cli http://target/ --proof --no-video --template technical --font mono

# spider mode with evidence
python bugbounty_hunter.py cli --spider http://target/ --session --template executive

# code / binary scans (no capture: there is no page to render)
python bugbounty_hunter.py cli --code E:/Projects/App --template print
python bugbounty_hunter.py cli --file app.apk
```

Flags: `--proof` / `--session` (capture), `--no-video` (stills only),
`--template <name|all|a,b>`, `--font <system|serif|mono|humanist>`.

## Scan shots and the gallery (on by default)

Every scan now also writes a `Screenshots` folder **beside the app**:

```
Screenshots/
    index.html            gallery of every shot in the run (self-contained)
    001_xss_reflect.png   one evidence card per finding
    002_csp.png
    ...
```

Each image is a card rendered by headless Chrome from the scanner's **own recorded
request data**: the probe URL, the payload inside it, the observation the scan matched,
the weakness class (CWE, with MITRE's name), CVSS, and the fix. The gallery embeds the
images base64, so it is one file with no external references. `--no-shots` skips all of
this; the older `--proof` / `--session` session folder (stills + `scan.mp4` clip) still
works and is independent.

Shots are cleared at the start of each run, so a gallery always shows exactly one scan.

## CWE definitions in the reports

`cwe_catalog.json` bundles MITRE's definitions for every weakness class the scanner can
report (fetched from `cwe-api.mitre.org`). Reports then carry:

- a **definition block on each finding** — name, description, what it causes if exploited,
  and MITRE's own mitigation list
- a **"CWE reference" appendix** listing each class once, in both the HTML and markdown

Findings do **not** carry a `cwe` field; the report resolves the class from the finding
key via the scanner's CWE map (`bbh_report._cwe_of`).

### Keeping the catalog current

```bash
python cwe_build.py --check          # coverage report, no network
python cwe_build.py                  # fetch anything missing from MITRE
python cwe_build.py --refresh        # re-fetch every id this project uses
python cwe_build.py --only 79 89     # fetch specific ids
```

MITRE rate-limits bursts with `403` — the builder backs off and retries. Ids that are
categories rather than weaknesses (e.g. `CWE-16`) are fetched from the `category/`
endpoint automatically.

### Verifying

```bash
python cwe_verify.py            # 26 checks: catalog, definitions, escapes, report embedding
python bbh_check_reports.py     # 12 checks against the report files a scan just wrote
```

Both suites exit non-zero on failure, so they can gate a build.

## HackerOne case files — ONE CASE PER FILE

The deliverable is a **self-contained case file per finding**, not one big report:

```
Screenshots/hackerone/case_01_xss_reflect.md        <- the submission (all H1 fields prefilled)
Screenshots/hackerone/case_01_xss_reflect_form.txt  <- the same content as form fields
Screenshots/hackerone/README.txt                    <- index: case, file, ready, title
```

HackerOne takes **one report per vulnerability**. A single "all findings" paste gets split
by triage, the split report loses its evidence links, and a bundle reads as automation
rather than a finding — so the old combined `hackerone_triage.md` is no longer written.
Each case file stands alone: every H1 field, this case's evidence list (video + stills, only
files that exist), and this case's own data-exposure block.

Cases marked `NOT YET` in the index were **not reproduced by hand**. Reproduce them first.

## Authenticated scans (`--cookie`) — where the payable bugs are

```bash
python bugbounty_hunter.py cli https://target/app --proof \
       --cookie "PHPSESSID=abc123; security=low"
```

Requests now go through a real **cookie jar**, so a `Set-Cookie` mid-crawl is followed the
way a browser follows it. Before this, BBH had no cookie option at all and accepted only
static headers — every logged-in surface, i.e. where most paid findings live, was invisible.

## Data capture: OFF by default (`--capture-data` to enable)

Exposed data is evidence, and it is also the fastest way to fall outside a program's rules.
Default (no flag) = **categories and counts only** — "3 email, 1 session_id" — with **no
values written anywhere**. With `--capture-data`, each match is written as **masked proof
only**: a bounded prefix, the value's length, and a SHA-256 prefix, never a full secret or a
full personal record.

Why masked and not raw: HackerOne's own disclosure guidelines say a report "should not
include third-party PII," while their FAQ confirms reporting exposed PII is not a violation
— "PII must be handled extremely carefully." Individual programs go further (GSA: "do not
exfiltrate data"; USPS: "do not exfiltrate any data under any circumstances"). Masked proof
answers the only question triage asks — *is this real and reachable?* — without creating a
second copy of somebody's data in your evidence folder.

If the capture flags **PII or a live secret**, the case file says so and tells you to stop
testing that surface and report immediately. That instruction is the point, not a formality.

## Honest limits

- Findings are **indicators**, not confirmed vulnerabilities; every report says so.
- Nothing is exploited, submitted, or modified — probes are read-only.
- The clip is a slideshow of stills, not a video of a live session: it shows the
  pages the scanner rendered, in order.
- Capture needs Chrome or Edge; without it the scan and the reports still work
  and the log explains that no stills were produced.
- FFmpeg is required for the clip; otherwise stills + manifest only.
