#!/usr/bin/env python3
"""cwe_build.py — build/extend the CWE definition catalog for BugBountyHunter.

Discovers every CWE id referenced in this project's sources, fetches any that are not
already in `cwe_catalog.json` from MITRE's CWE API, and merges them in (existing entries
are kept). The catalog is bundled so reports work offline.

    python cwe_build.py             # add anything missing
    python cwe_build.py --refresh   # re-fetch every id the project uses
    python cwe_build.py --check     # report coverage without touching the file
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG = os.path.join(HERE, "cwe_catalog.json")
API = "https://cwe-api.mitre.org/api/v1/cwe/weakness/%s"
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BugBountyHunter/1.0"}

SOURCES = ["bugbounty_hunter.py", "bbh_report.py", "bbh_capture.py", "knowledge.py"]


def project_ids():
    ids = {}
    for name in SOURCES:
        p = os.path.join(HERE, name)
        if not os.path.exists(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as fh:
            txt = fh.read()
        for m in re.finditer(r"CWE-(\d+)", txt):
            ids.setdefault("CWE-%s" % m.group(1), set()).add(name)
    return ids


def load():
    try:
        with open(CATALOG, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {"_source": "MITRE CWE API (cwe-api.mitre.org)", "weaknesses": {}}


def fetch(cid):
    """Fetch one entry. CWE ids are not all weaknesses: CWE-16 is a CATEGORY, so the
    weakness/ endpoint 404s on it. Try weakness -> category -> view, and keep whichever
    answers. MITRE returns mitigations/consequences as OBJECTS — filtering for strings
    silently yields zero of them (that bug shipped once and a test caught it).

    MITRE also rate-limits: a burst earns 403 Forbidden, so a 403/429 is retried with
    growing backoff before being reported as a failure."""
    import time as _t
    last = None
    for kind, key in (("weakness", "Weaknesses"), ("category", "Categories"),
                      ("view", "Views")):
        d = None
        for attempt in range(4):
            try:
                req = urllib.request.Request(API % (kind + "/" + cid), headers=UA)
                with urllib.request.urlopen(req, timeout=40) as r:
                    d = json.loads(r.read().decode("utf-8", "replace"))
                break
            except urllib.error.HTTPError as e:
                last = e
                if e.code in (403, 429) and attempt < 3:
                    wait = 5 * (attempt + 1)
                    print("      rate-limited (%d) on %s/%s — waiting %ds"
                          % (e.code, kind, cid, wait))
                    _t.sleep(wait)
                    continue
                break
            except Exception as e:
                last = e
                break
        else:
            continue
        if d is None:
            continue
        w = (d.get(key) or [{}])[0]
        if not w:
            continue
        return {
            "id": "CWE-%s" % w.get("ID", cid),
            "kind": kind,
            "name": w.get("Name") or w.get("CategoryName") or "",
            "abstraction": w.get("Abstraction") or (kind.upper() if kind != "weakness" else ""),
            "status": w.get("Status") or "",
            "likelihood": w.get("LikelihoodOfExploit") or "",
            "description": (w.get("Description") or "").strip(),
            "extended": (w.get("ExtendedDescription") or "").strip(),
            "mitigations": [
                {"id": m.get("MitigationID", ""), "phase": m.get("Phase") or [],
                 "strategy": m.get("Strategy") or "",
                 "description": " ".join((m.get("Description") or "").split())}
                for m in (w.get("PotentialMitigations") or []) if isinstance(m, dict)
            ],
            "consequences": [
                {"scope": c.get("Scope") or [], "impact": c.get("Impact") or [],
                 "note": " ".join((c.get("Note") or "").split())}
                for c in (w.get("CommonConsequences") or []) if isinstance(c, dict)
            ],
            "detection": [
                {"method": d2.get("Method") or "",
                 "description": " ".join((d2.get("Description") or "").split())}
                for d2 in (w.get("DetectionMethods") or []) if isinstance(d2, dict)
            ],
            "url": "https://cwe.mitre.org/data/definitions/%s.html" % cid,
        }
    raise last if last else RuntimeError("no endpoint answered for %s" % cid)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--only", nargs="*", default=None,
                    help="fetch just these ids, e.g. --only 16 94")
    a = ap.parse_args()

    cat = load()
    w = cat.setdefault("weaknesses", {})
    ids = project_ids()
    missing = sorted([i for i in ids if i not in w],
                     key=lambda k: int(k.split("-")[1]))
    print("project CWEs: %d | catalogued: %d | missing: %d %s"
          % (len(ids), len(ids) - len(missing), len(missing), missing))
    if (a.check or (not missing and not a.refresh)) and not a.only:
        for i in sorted(ids, key=lambda k: int(k.split("-")[1])):
            d = w.get(i)
            print("  %-10s %-58s %s" % (i, (d or {}).get("name", "MISSING")[:58],
                                        "%d mitigation(s)" % len((d or {}).get("mitigations") or [])))
        return 0 if not missing else 1

    todo = sorted(ids, key=lambda k: int(k.split("-")[1])) if a.refresh else missing
    if a.only:
        todo = ["CWE-%s" % str(x).replace("CWE-", "") for x in a.only]
    ok = fail = 0
    for cid in todo:
        n = cid.split("-")[1]
        try:
            w[cid] = fetch(n)
            ok += 1
            print("  fetched %-10s %s" % (cid, w[cid]["name"][:62]))
        except Exception as e:
            fail += 1
            print("  FAILED  %-10s %s" % (cid, str(e)[:80]))
            if cid not in w:
                # keep the id resolvable even when MITRE has retired it (e.g. CWE-16 is
                # deprecated): a link plus a note beats an empty definition
                w[cid] = {"id": cid, "name": "(no MITRE entry returned)", "abstraction": "",
                          "status": "unavailable from the API", "likelihood": "",
                          "description": "MITRE's API did not return a definition for this id; "
                                         "it may be deprecated or replaced. Follow the link.",
                          "extended": "", "mitigations": [], "consequences": [],
                          "detection": [],
                          "url": "https://cwe.mitre.org/data/definitions/%s.html" % n}
        time.sleep(0.3)

    cat["_source"] = "MITRE CWE API (cwe-api.mitre.org)"
    cat["_note"] = ("Definitions fetched from the authoritative source, bundled for offline use. "
                    "Extended for BugBountyHunter's own weakness set.")
    cat["_fetched"] = time.strftime("%Y-%m-%d %H:%M")
    cat["_counts"] = {"added_or_refreshed": ok, "failed": fail, "total": len(w)}
    with open(CATALOG, "w", encoding="utf-8") as fh:
        json.dump(cat, fh, indent=1)
    print()
    print("catalog now has %d entries (%d ok, %d failed)" % (len(w), ok, fail))
    return 0 if not fail else 1


if __name__ == "__main__":
    sys.exit(main())
