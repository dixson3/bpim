#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
# Copyright (c) 2026 James Dixson (dixson3). MIT License.
"""Read-only Markdown link check (Momotron bundled tool `md-link-check`).

Every relative link ``](target)`` in every ``*.md`` file under ``--root`` must resolve to an
existing file (anchors and URLs are skipped; percent-encoded paths are decoded). Prints
``{"ok", "files", "links", "problems"}``
with root-relative paths; exits 0 when ok, 1 otherwise. Writes nothing.
"""

import argparse
import json
import re
import sys
import urllib.parse
from pathlib import Path

LINK = re.compile(r"\]\(([^)\s]+)\)")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    root = Path(ap.parse_args(argv).root)
    problems, links = [], 0
    files = sorted(p for p in root.rglob("*.md") if p.is_file())
    for f in files:
        for target in LINK.findall(f.read_text(encoding="utf-8")):
            if "://" in target or target.startswith(("#", "mailto:")):
                continue
            links += 1
            # a link may percent-encode characters of the file name (%23 for #, %20 for a space)
            if not (f.parent / urllib.parse.unquote(target.split("#", 1)[0])).exists():
                problems.append(f"{f.as_posix()}: broken link {target}")
    out = {"ok": not problems, "files": len(files), "links": links, "problems": sorted(problems)}
    print(json.dumps(out, sort_keys=True))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
