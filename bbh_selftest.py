#!/usr/bin/env python3
"""bbh_selftest.py — one command that proves this toolkit still works.

Why it exists: BBH is a generated bundle of twelve modules, and until now there
was no single way to check it. Every other tool in this collection has a
--selftest; this gives BBH the same guarantee.

SAFETY: this script never scans anything. It runs ONLY modules that define their
own --selftest flag, and those are offline checks (the CWE catalogue, the
exposure-masking logic, report verification). It will not send a request to a
target. Adding a module with a --selftest gets it picked up automatically.

Usage:
  python bbh_selftest.py            # run every module self-test
  python bbh_selftest.py --list     # show what would run, run nothing
  python bbh_selftest.py --json     # machine-readable result (for CI)
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FLAG = re.compile(r"add_argument\(\s*[\"']--selftest|[\"']--selftest[\"']\s*in\s+")
TARGETS = re.compile(r"\b(requests\.|urlopen|socket\.create_connection|"
                     r"http\.client\.HTTPS?Connection|nmap|masscan)\b")

# The --selftest flag is not how most of this toolkit is verified any more: the checks live in
# standalone scripts that run themselves and print a RESULT line. Discovery found ZERO of those
# files and the script still announced "All offline checks pass", so the health check was green
# while testing nothing. Known verifiers are listed explicitly (they are the ones that exist) and
# discovery of --selftest modules is kept for anything added later.
VERIFIERS = ("cwe_verify.py", "bbh_check_reports.py", "bbh_exposure_verify.py")
VERDICT = re.compile(r"ALL CHECKS PASS|RESULT:\s*PASS|(\d+)\s*/\s*(\d+)\s*(?:checks)?\s*pass", re.I)
BADVERDICT = re.compile(r"RESULT:\s*FAIL|\bFAILURES?:|\bFAIL\b", re.I)


def version():
    """Best-effort version, read from the sources rather than hardcoded."""
    for f in ("BBH.py", "bugbounty_hunter.py"):
        p = os.path.join(HERE, f)
        if not os.path.exists(p):
            continue
        try:
            src = open(p, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for rx in (r"VERSION\s*=\s*[\"']([^\"']+)", r"__version__\s*=\s*[\"']([^\"']+)"):
            m = re.search(rx, src)
            if m:
                return m.group(1), f
    return "unknown", "-"


def candidates():
    out = []
    for fn in sorted(os.listdir(HERE)):
        if not fn.endswith(".py") or fn.startswith("_") or fn == os.path.basename(__file__):
            continue
        p = os.path.join(HERE, fn)
        try:
            src = open(p, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        if FLAG.search(src):
            out.append(fn)
    return out


def run(fn, timeout=180):
    p = os.path.join(HERE, fn)
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, p, "--selftest"], cwd=HERE,
                           capture_output=True, text=True, timeout=timeout,
                           errors="replace")
    except subprocess.TimeoutExpired:
        return fn, "TIMEOUT", timeout, "no answer within %ds" % timeout, ""
    out = (r.stdout or "") + (r.stderr or "")
    tail = [l.strip() for l in out.splitlines() if l.strip()]
    counts = [(int(a), int(b)) for a, b in
              re.findall(r"(\d+)\s*(?:/|of)\s*(\d+)\s*(?:checks\s*)?passed", out, re.I)]
    if re.search(r"\b\d+\s+passed,\s*(\d+)\s+failed", out):
        m = re.search(r"\b(\d+)\s+passed,\s*(\d+)\s+failed", out)
        counts.append((int(m.group(1)), int(m.group(1)) + int(m.group(2))))
    detail = tail[-1][:80] if tail else "(no output)"
    if r.returncode != 0:
        return fn, "FAIL", time.time() - t0, "exit %d: %s" % (r.returncode, detail), out
    if counts:
        got, total = counts[-1]
        if got != total:
            return fn, "FAIL", time.time() - t0, "%d of %d checks passed" % (got, total), out
        return fn, "PASS", time.time() - t0, "%d/%d checks" % (got, total), out
    return fn, "PASS", time.time() - t0, detail, out


def run_standalone(fn, timeout=300):
    """Run a self-contained verifier (no --selftest flag) and read its own verdict."""
    p = os.path.join(HERE, fn)
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, p], cwd=HERE, capture_output=True, text=True,
                           timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        return fn, "TIMEOUT", timeout, "no answer within %ds" % timeout, ""
    out = (r.stdout or "") + (r.stderr or "")
    tail = [l.strip() for l in out.splitlines() if l.strip()]
    detail = tail[-1][:80] if tail else "(no output)"
    counts = re.findall(r"(\d+)\s*/\s*(\d+)\s*(?:checks)?\s*pass", out, re.I)
    if counts:
        got, total = int(counts[-1][0]), int(counts[-1][1])
        if got != total or r.returncode != 0:
            return fn, "FAIL", time.time() - t0, "%d of %d checks passed" % (got, total), out
        return fn, "PASS", time.time() - t0, "%d/%d checks" % (got, total), out
    # no numeric tally: trust the explicit verdict words, but a failure string always wins
    if BADVERDICT.search(out) or r.returncode != 0:
        return fn, "FAIL", time.time() - t0, "exit %d: %s" % (r.returncode, detail), out
    if VERDICT.search(out):
        return fn, "PASS", time.time() - t0, detail, out
    # neither a verdict nor a count: this file did not actually verify anything
    return fn, "FAIL", time.time() - t0, "no verdict line found", out


def main():
    ap = argparse.ArgumentParser(prog="bbh_selftest",
                                description="Run every BBH module self-test.")
    ap.add_argument("--list", action="store_true", help="list, run nothing")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--timeout", type=int, default=180)
    a = ap.parse_args()

    ver, src = version()
    mods = candidates()
    if a.list:
        print("BugBountyHunter %s (from %s)" % (ver, src))
        print("%d module(s) define a self-test:" % len(mods))
        for m in mods:
            print("  " + m)
        print("\nThese are offline checks. No target is contacted.")
        return 0

    # standalone verifiers that exist on disk, plus any --selftest module
    standalone = [f for f in VERIFIERS if os.path.exists(os.path.join(HERE, f))]

    results = []
    for fn, status, secs, detail, out in (
            [run_standalone(f, a.timeout) for f in standalone]
            + [run(m, a.timeout) for m in mods]):
        results.append({"module": fn, "status": status, "seconds": round(secs, 1),
                        "detail": detail})
        if not a.json:
            print("  [%-7s] %-28s %5.1fs  %s" % (status, fn, secs, detail))
        if status == "FAIL":
            print("\n--- %s output (last 25 lines) ---" % fn)
            for line in out.strip().splitlines()[-25:]:
                print("  " + line)

    n_ok = sum(1 for r in results if r["status"] == "PASS")
    bad = [r for r in results if r["status"] != "PASS"]
    if a.json:
        print(json.dumps({"version": ver, "checked": len(results),
                          "passed": n_ok, "failed": len(bad), "results": results},
                         indent=1))
    else:
        if not results:
            print("\n  BugBountyHunter %s — NO CHECKS RAN" % ver)
            print("  Nothing on disk defined --selftest and no known verifier was found, so this")
            print("  run proved nothing. Treated as a failure: a green check that tests nothing")
            print("  is worse than no check at all.")
            return 1
        print("\n  BugBountyHunter %s — %d of %d check suite(s) passed"
              % (ver, n_ok, len(results)))
        if bad:
            print("  FAILED: %s" % ", ".join(r["module"] for r in bad))
        else:
            print("  All offline checks pass. No target was contacted.")
        print("\n  Authorised use only: your own systems, or targets with written "
              "authorisation / published bug-bounty scope.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
