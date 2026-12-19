#!/usr/bin/env python3
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
# Copyright (c) 2026 James Dixson (dixson3). MIT License.
"""Idempotent index-entry writer (Momotron bundled tool `index-entry`).

Ensures ``--index`` holds exactly one entry line for ``--key``::

    - <key>: <text> <!-- op:<operation-key> -->

``--check`` only inspects (the postcondition): it prints the same outputs plus ``satisfied`` and
never writes. Without ``--check`` the entry is replaced or appended (atomic rewrite) unless it is
already present, so re-running the same operation after a lost acknowledgement changes nothing.
Outputs are deterministic: ``{"index", "key", "entry_sha256", "operation_key"}``.
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

HEADER = "# Index\n\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--text", required=True)
    ap.add_argument("--operation-key", required=True)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    if "\n" in a.key + a.text or ":" in a.key:
        print(json.dumps({"error": "key and text are single lines; key has no ':'"}))
        return 2
    index = Path(a.index)
    prefix = f"- {a.key}: "
    line = f"{prefix}{a.text} <!-- op:{a.operation_key} -->"
    lines = index.read_text(encoding="utf-8").splitlines() if index.exists() else []
    mine = [i for i, ln in enumerate(lines) if ln.startswith(prefix)]
    satisfied = len(mine) == 1 and lines[mine[0]] == line
    out = {
        "index": index.as_posix(),
        "key": a.key,
        "entry_sha256": hashlib.sha256(line.encode()).hexdigest(),
        "operation_key": a.operation_key,
    }
    if a.check:
        print(json.dumps({**out, "satisfied": satisfied}, sort_keys=True))
        return 0
    if not satisfied:
        if mine:
            lines[mine[0]] = line
            lines = [ln for i, ln in enumerate(lines) if i not in mine[1:]]
            body = "\n".join(lines) + "\n"
        else:
            body = ("\n".join(lines) + "\n" if lines else HEADER) + line + "\n"
        index.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{index.name}.", dir=index.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
        os.replace(tmp, index)
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
