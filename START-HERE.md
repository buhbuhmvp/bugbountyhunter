# BugBountyHunter — start here

## What it is
A web/binary **indicator** scanner: crawls a target, probes parameters with benign markers,
and writes a report plus evidence. Findings are leads to confirm by hand — never a verdict.

## Run it
Double-click **`F:\Bounty Programs\START-BugBountyHunter.bat`** for a menu:
GUI, quick scan, authenticated scan, full capture (shots + validation + video + H1 case
files), or the self-tests.

Why the menu wraps Python instead of the exe for CLI scans: the shipped exe is a **windowed**
build (`console=False`), so CLI output has nowhere to print. The GUI tab works by
double-click; everything command-line goes through the interpreter.

## The flags that matter
- `--cookie "PHPSESSID=...; security=low"` — **authenticated scans.** The cookie goes into a
  real cookie jar, so a `Set-Cookie` mid-crawl is followed instead of logging the scan out.
  Most payable findings live behind a login, so this is the flag that matters most.
- `--capture-data` — **exposed data.** Without it (the default) you get *categories and
  counts only*: "3 email, 1 session_id", with **no values written**. With it, each match is
  written as **masked proof** — bounded prefix, length, SHA-256 prefix — never a full secret
  or personal record. Every output file is scrubbed at the write boundary either way.
- `--proof` / `--session` — capture evidence (stills, and a clip with `--proof`).
- `--no-video`, `--no-shots`, `--no-h1`, `--no-validation` — skip stages you don't need.
- `--template executive|technical|priority|neon|all`, `--font system|serif|mono|humanist`.

## What a run produces
- `Screenshots/NNN_<class>.png` + `index.html` gallery
- `Screenshots/validation/` — a replay per finding: **VALIDATED / FIX CONFIRMED / NOT REPRODUCED**
- `Screenshots/video/` — the full scan as frames (not a 3-image slideshow)
- `Screenshots/hackerone/case_NN_<class>.md` — **one case per finding**, every field a
  HackerOne form asks for, in form order, with its own evidence list and exposure block
- `Screenshots/hackerone/README.txt` — index with a `YES` / `NOT YET` submit-ready flag
- `Screenshots/reports/finding_NN_<class>.md` + `.html` — **an individual report per
  finding** (a full scan writes one report per finding as well as the combined report), plus
  a `reports/README.txt` index
- `bbreport.<theme>.html` + `bbreport.md` — the combined report for the whole scan

**Submit one case at a time.** `NOT YET` means it was not reproduced by hand yet.

## Check it is healthy
```
python cwe_verify.py            -> 26/26
python bbh_check_reports.py     -> 12/12
python bbh_exposure_verify.py   -> ALL CHECKS PASS (no raw PII in any artifact, both modes)
```

## Honest limits
- Indicators only — reproduce before reporting. `NOT YET` cases are exactly that.
- Its own class vocabulary is smaller than Scan Suite+'s (32 classes vs 59, and no APK/code
  deep-scan or Docker packaging).
- Accuracy is measured, not claimed: see `BBH-VS-SS-PLUS.md`.
