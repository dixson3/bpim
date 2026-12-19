"""Bound invocation rendering for the published definition profile."""

import json
import re

from bpim.definitions import MAX_BYTES, require, text

TARGETS = ("issue-graph", "process")
COMPILER = "bpim.process-template/1"
MAX_RENDER_BYTES = 1024 * 1024


def bind(graph, fmt, supplied):
    parameters = graph["parameters"]
    require(isinstance(supplied, dict), "bindings", "expected-map")
    require(supplied.keys() <= parameters.keys(), "bindings", "unknown-variable")
    for name, value in supplied.items():
        text(value, f"bindings.{name}")
    require(
        len(json.dumps(supplied, ensure_ascii=False).encode()) <= MAX_BYTES,
        "bindings",
        "size-limit",
    )
    resolved = {}
    defaulted = []
    for name, spec in parameters.items():
        if name in supplied:
            resolved[name] = supplied[name]
        else:
            require("default" in spec, f"bindings.{name}", "required-variable")
            resolved[name] = spec["default"]
            defaulted.append(name)

    remaining = MAX_RENDER_BYTES

    def render(value):
        nonlocal remaining
        parts = []
        offset = 0
        matches = (
            re.finditer(r"\{\{([^{}]*)\}\}", value) if fmt.startswith("beads-") else ()
        )
        for match in matches:
            literal = value[offset : match.start()]
            replacement = resolved[match.group(1)]
            remaining -= len(literal.encode()) + len(replacement.encode())
            require(remaining >= 0, "render", "size-limit")
            parts.extend((literal, replacement))
            offset = match.end()
        tail = value[offset:]
        remaining -= len(tail.encode())
        require(remaining >= 0, "render", "size-limit")
        parts.append(tail)
        return "".join(parts)

    description = render(graph["description"])
    steps = [
        {
            **step,
            "title": render(step["title"]),
            "description": render(step["description"]),
        }
        for step in graph["steps"]
    ]
    return {
        "supplied": supplied,
        "resolved": resolved,
        "defaulted": sorted(defaulted),
        "description": description,
        "steps": steps,
    }
