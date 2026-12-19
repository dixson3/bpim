#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
# Copyright (c) 2026 James Dixson (dixson3). MIT License.
"""Read-only text measurement (Momotron bundled tool `text-metrics`), for bounded experiments.

Counts lines, words and the lines matching ``--pattern`` (a Python regular expression) in
``--path``. Prints ``{"path", "lines", "words", "matches", "pattern", "sha256"}``; exits 0 whenever
the measurement ran (a low count is an observation, not a failure).
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    ap.add_argument("--pattern", required=True)
    a = ap.parse_args(argv)
    p = Path(a.path)
    data = p.read_bytes()
    text = data.decode("utf-8")
    rx = re.compile(a.pattern)
    lines = text.splitlines()
    out = {
        "path": p.as_posix(),
        "lines": len(lines),
        "words": len(text.split()),
        "matches": sum(1 for ln in lines if rx.search(ln)),
        "pattern": a.pattern,
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
