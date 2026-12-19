#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
# Copyright (c) 2026 James Dixson (dixson3). MIT License.
"""Read-only ADR index check (Momotron bundled tool `adr-index-check`).

Every ADR file ``NNNN-*.md`` in ``--adr-dir`` must start with a ``# `` title and be linked from
``--index``; every relative Markdown link in the index must resolve. Paths are taken relative to
the working directory and reported that way, so the output is deterministic. Prints one JSON
object ``{"ok", "adrs", "links", "problems"}``; exits 0 when ok, 1 otherwise. Writes nothing.
"""

import argparse
import json
import re
import sys
from pathlib import Path

LINK = re.compile(r"\]\(([^)\s]+)\)")
ADR = re.compile(r"^\d{4}-.+\.md$")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", required=True)
    ap.add_argument("--adr-dir", required=True)
    a = ap.parse_args(argv)
    index, adr_dir = Path(a.index), Path(a.adr_dir)
    problems: list[str] = []
    text = index.read_text(encoding="utf-8")
    linked: set[Path] = set()
    links = 0
    for target in LINK.findall(text):
        if "://" in target or target.startswith(("#", "mailto:")):
            continue
        links += 1
        rel = (index.parent / target.split("#", 1)[0]).resolve()
        linked.add(rel)
        if not rel.exists():
            problems.append(f"{index.as_posix()}: broken link {target}")
    adrs = sorted(p for p in adr_dir.iterdir() if p.is_file() and ADR.match(p.name))
    for p in adrs:
        name = p.as_posix()
        if p.resolve() not in linked:
            problems.append(f"{name}: not linked from {index.as_posix()}")
        first = p.read_text(encoding="utf-8").splitlines()[:1]
        if not first or not first[0].startswith("# "):
            problems.append(f"{name}: first line is not a '# ' title")
    out = {"ok": not problems, "adrs": len(adrs), "links": links, "problems": sorted(problems)}
    print(json.dumps(out, sort_keys=True))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
