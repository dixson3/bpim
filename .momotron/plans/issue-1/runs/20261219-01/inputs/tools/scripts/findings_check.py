#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
# Copyright (c) 2026 James Dixson (dixson3). MIT License.
"""Read-only validation-round findings check (Momotron bundled tool `findings-check`).

``--findings`` is a JSON file ``{"subject": DIGEST, "reviews": [{"role", "verdict", "findings":
[{"id", "subject", "severity", "disposition", ...}]}]}``. Every finding must carry a non-empty
``subject``, a ``severity`` of ``blocking`` or ``nonblocking`` and a known ``disposition``; every
verdict must be ``accept`` or ``revise``. Prints ``{"ok", "route", "verdict", "findings", "open",
"blocking", "notes", "problems"}``: route ``accept`` when every review accepts and no open finding
is blocking, else ``revise``. Open nonblocking findings do not hold up an accepted round; they are
counted in ``notes`` and recorded with the accepted revision. Exits 1 (no route) when a finding or
verdict is malformed, so a malformed round can never route ``accept``.
"""

import argparse
import json
import sys
from pathlib import Path

DISPOSITIONS = ("open", "fixed", "rejected", "deferred")
SEVERITIES = ("blocking", "nonblocking")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    path = Path(ap.parse_args(argv).findings)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        print(json.dumps({"ok": False, "problems": [f"{path}: cannot read findings: {e}"]}))
        return 1
    if not isinstance(doc, dict):
        print(json.dumps({"ok": False, "problems": [f"{path}: findings must be a JSON object"]}))
        return 1
    problems, total, open_, blocking = [], 0, 0, 0
    verdicts = []
    for r in doc.get("reviews") or []:
        role = r.get("role", "?")
        verdicts.append(r.get("verdict"))
        if r.get("verdict") not in ("accept", "revise"):
            problems.append(f"{role}: verdict must be accept or revise, got {r.get('verdict')!r}")
        for i, f in enumerate(r.get("findings") or [], 1):
            total += 1
            fid = f.get("id") if isinstance(f, dict) else None
            where = f"{role} finding {fid or i}"
            if not isinstance(f, dict):
                problems.append(f"{where}: not an object")
                continue
            if not isinstance(f.get("subject"), str) or not f["subject"].strip():
                problems.append(f"{where}: missing subject")
            if f.get("severity") not in SEVERITIES:
                problems.append(f"{where}: severity must be one of {', '.join(SEVERITIES)}")
            if f.get("disposition") not in DISPOSITIONS:
                problems.append(f"{where}: disposition must be one of {', '.join(DISPOSITIONS)}")
            elif f["disposition"] == "open":
                open_ += 1
                if f.get("severity") == "blocking":
                    blocking += 1
    if not verdicts:
        problems.append("no reviews")
    ok = not problems
    accept = ok and blocking == 0 and all(v == "accept" for v in verdicts)
    route = "accept" if accept else "revise"
    out = {
        "ok": ok,
        "route": route,
        "verdict": route,
        "findings": total,
        "open": open_,
        "blocking": blocking,
        "notes": open_ - blocking if accept else 0,
        "problems": problems,
    }
    print(json.dumps(out, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
