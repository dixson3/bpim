"""The bounded, non-evaluating workflow definition profile."""

import hashlib
import json
import math
import re
import tomllib
from collections import defaultdict, deque
from dataclasses import dataclass

PROFILE = "bpim.workflow-definitions/1"
FORMATS = ("beads-toml", "beads-edn", "pim-process-edn")
MAX_BYTES = 256 * 1024
ALIAS = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
TOKEN = re.compile(r'[^\s,;()\[\]{}"]+')
EDN_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]|\\(?:["\\trn]|u[0-9a-fA-F]{4}))*"')
COMMENT = re.compile(r"[^\r\n]*")


class DefinitionError(Exception):
    status = 400
    code = "invalid-definition"

    def __init__(self, field, cause):
        self.field = field
        self.cause = cause
        super().__init__(f"{field}: {cause}")


def require(condition, field, cause):
    if not condition:
        raise DefinitionError(field, cause)


@dataclass(frozen=True)
class Atom:
    kind: str
    name: str


class Reader:
    """Read the EDN subset, retaining list/vector and atom distinctions."""

    def __init__(self, source):
        self.source = source
        self.pos = 0

    def skip(self):
        while self.pos < len(self.source):
            char = self.source[self.pos]
            if char in " \t\r\n,":
                self.pos += 1
            elif char == ";":
                match = COMMENT.match(self.source, self.pos)
                self.pos = match.end() if match else len(self.source)
            else:
                break

    def read(self, depth=0):
        self.skip()
        require(depth <= 32, "source", "nesting-limit")
        require(self.pos < len(self.source), "source", "unexpected-end")
        char = self.source[self.pos]
        if char == '"':
            try:
                value, end = json.JSONDecoder().raw_decode(self.source, self.pos)
            except ValueError as exc:
                raise DefinitionError("source", "invalid-string") from exc
            require(
                EDN_STRING.fullmatch(self.source, self.pos, end),
                "source",
                "invalid-escape",
            )
            self.pos = end
            return text(value, "source")
        if char in "([{":
            self.pos += 1
            end = {"(": ")", "[": "]", "{": "}"}[char]
            items = []
            while True:
                self.skip()
                require(self.pos < len(self.source), "source", "unclosed-form")
                if self.source[self.pos] == end:
                    self.pos += 1
                    break
                items.append(self.read(depth + 1))
            if char == "{":
                require(len(items) % 2 == 0, "source", "odd-map")
                result = {}
                for key, value in zip(items[::2], items[1::2], strict=True):
                    require(isinstance(key, (str, Atom)), "source", "invalid-map-key")
                    require(key not in result, "source", "duplicate-map-key")
                    result[key] = value
                return result
            return tuple(items) if char == "(" else items
        match = TOKEN.match(self.source, self.pos)
        if match is None:
            raise DefinitionError("source", "invalid-token")
        spelling = match.group()
        self.pos += len(spelling)
        if spelling in ("true", "false"):
            return spelling == "true"
        if spelling == "nil":
            return None
        if re.fullmatch(r"-?(?:0|[1-9][0-9]{0,18})", spelling):
            return int(spelling)
        require(
            re.fullmatch(r":?[A-Za-z][A-Za-z0-9._/-]*", spelling) is not None,
            "source",
            "unsupported-token",
        )
        return Atom(
            "keyword" if spelling.startswith(":") else "symbol", spelling.lstrip(":")
        )

    def document(self):
        value = self.read()
        self.skip()
        require(self.pos == len(self.source), "source", "trailing-form")
        return value


def keys(value, required, optional, field, edn=False):
    require(isinstance(value, dict), field, "expected-map")
    if edn:
        require(
            all(isinstance(key, Atom) and key.kind == "keyword" for key in value),
            field,
            "expected-keyword-keys",
        )
        value = {key.name: item for key, item in value.items()}
    require(set(required) <= value.keys(), field, "missing-field")
    unknown = value.keys() - set(required) - set(optional)
    require(
        not unknown, field, "unknown-field: " + ", ".join(sorted(map(str, unknown)))
    )
    return value


def text(value, field):
    require(isinstance(value, str), field, "expected-string")
    try:
        value.encode("utf-8")
    except UnicodeError as exc:
        raise DefinitionError(field, "invalid-text") from exc
    require("\x00" not in value, field, "invalid-text")
    return value


def alias(value, field):
    require(isinstance(value, str) and ALIAS.fullmatch(value), field, "invalid-alias")
    return value


def atom(value, kind, field):
    require(isinstance(value, Atom) and value.kind == kind, field, f"expected-{kind}")
    return value.name


def declarations(value, edn, native=False):
    require(isinstance(value, dict), "parameters", "expected-map")
    result = {}
    for name, spec in value.items():
        if native:
            name = atom(name, "keyword", "parameters")
        name = alias(name, "parameters")
        field = f"parameters.{name}"
        spec = keys(
            spec, ("type",) if native else (), ("required", "default"), field, edn
        )
        if native:
            require(
                spec["type"] == Atom("keyword", "string"), field, "unsupported-type"
            )
        require(
            set(spec) - {"type"} in ({"required"}, {"default"}),
            field,
            "required-or-default",
        )
        if "required" in spec:
            require(spec["required"] is True, field, "expected-required-true")
        else:
            text(spec["default"], field)
        result[name] = {
            "type": "string",
            **{k: v for k, v in spec.items() if k != "type"},
            "locator": f"{'parameters' if native else 'vars'}.{name}",
            "uses": [],
        }
    return result


def check_graph(steps):
    ids = {step["id"] for step in steps}
    require(len(ids) == len(steps), "steps", "duplicate-id")
    remaining = {}
    dependents = defaultdict(list)
    for step in steps:
        needs = step["needs"]
        name = step["id"]
        require(len(set(needs)) == len(needs), name, "duplicate-edge")
        require(set(needs) <= ids, name, "unknown-prerequisite")
        remaining[name] = len(needs)
        for prerequisite in needs:
            dependents[prerequisite].append(name)
    ready = deque(name for name, count in remaining.items() if not count)
    while ready:
        name = ready.popleft()
        del remaining[name]
        for dependent in dependents[name]:
            remaining[dependent] -= 1
            if not remaining[dependent]:
                ready.append(dependent)
    require(not remaining, "steps", "cycle")


def beads(document, edn):
    doc = keys(
        document,
        ("formula", "version", "type", "steps"),
        ("description", "vars"),
        "source",
        edn,
    )
    require(
        type(doc["version"]) is int and doc["version"] == 1,
        "version",
        "unsupported-version",
    )
    require(doc["type"] == "workflow", "type", "unsupported-type")
    formula = alias(doc["formula"], "formula")
    parameters = declarations(doc.get("vars", {}), edn)
    require(
        isinstance(doc["steps"], list) and doc["steps"],
        "steps",
        "expected-nonempty-vector",
    )
    steps = []

    def template(value, field):
        value = text(value, field)
        residue = re.sub(r"\{\{[^{}]*\}\}", "", value)
        require(
            "{{" not in residue and "}}" not in residue,
            field,
            "malformed-interpolation",
        )
        for match in re.finditer(r"\{\{([^{}]*)\}\}", value):
            name = match.group(1)
            require(name in parameters, field, "unknown-variable")
            parameters[name]["uses"].append(field)
        return value

    description = template(doc.get("description", ""), "description")
    for item in doc["steps"]:
        item = keys(item, ("id", "title"), ("description", "needs"), "steps", edn)
        name = alias(item["id"], "steps.id")
        needs = item.get("needs", [])
        require(isinstance(needs, list), name, "expected-vector")
        steps.append(
            {
                "id": name,
                "title": template(item["title"], f"{name}.title"),
                "description": template(
                    item.get("description", ""), f"{name}.description"
                ),
                "needs": [alias(n, f"{name}.needs") for n in needs],
                "locator": name,
            }
        )
    check_graph(steps)
    return {
        "steps": steps,
        "parameters": parameters,
        "description": description,
        "provenance": {"formula": formula},
        "edges": [
            {"from": n, "to": s["id"], "locator": f"{s['id']}.needs[{i}]"}
            for s in steps
            for i, n in enumerate(s["needs"])
        ],
    }


def form(value, name, minimum, maximum=None):
    require(
        isinstance(value, tuple)
        and len(value) >= minimum
        and (maximum is None or len(value) <= maximum)
        and value[0] == Atom("symbol", name),
        name,
        "invalid-form",
    )
    return value


def native(document):
    _, header, namespace = form(document, "pim", 3, 3)
    header = keys(header, ("format", "version", "role", "id"), (), "pim", True)
    require(
        header["format"] == Atom("keyword", "pim/document")
        and header["role"] == Atom("keyword", "definition"),
        "pim",
        "unsupported-document",
    )
    require(
        type(header["version"]) is int and header["version"] == 1,
        "version",
        "unsupported-version",
    )
    document_id = text(header["id"], "pim.id")
    _, ns, context, process = form(namespace, "namespace", 4, 4)
    ns = atom(ns, "symbol", "namespace")
    require(
        re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z][A-Za-z0-9_-]*)*", ns)
        and not ns.endswith(".lock"),
        "namespace",
        "invalid-namespace",
    )
    context = keys(context, ("app",), (), "namespace", True)
    require(
        context["app"] == Atom("symbol", "process"), "namespace.app", "unsupported-app"
    )
    _, proc, props, *children = form(process, "process", 4)
    proc = alias(atom(proc, "symbol", "process"), "process")
    props = keys(props, ("title",), ("parameters",), "process", True)
    title = text(props["title"], "process.title")
    params = declarations(props.get("parameters", {}), True, True)
    nodes = {}
    flows = []
    identities = {proc}
    for child in children:
        if not isinstance(child, tuple) or len(child) < 2:
            raise DefinitionError("process", "invalid-form")
        head, identifier, *tail = child
        kind = atom(head, "symbol", "form")
        name = alias(atom(identifier, "symbol", kind), kind)
        require(name not in identities, name, "duplicate-id")
        identities.add(name)
        if kind in ("start", "end"):
            if len(child) == 3:
                keys(tail[0], (), (), name, True)
            form(child, kind, 2, 2)
            nodes[name] = {"kind": kind}
        elif kind == "task":
            form(child, kind, 3, 3)
            data = keys(tail[0], ("title", "executor"), (), name, True)
            executor = keys(
                data["executor"], ("kind", "role"), (), name + ".executor", True
            )
            require(
                executor["kind"] == Atom("keyword", "agent"),
                name,
                "unsupported-executor",
            )
            nodes[name] = {
                "kind": kind,
                "title": text(data["title"], name),
                "executor": {"kind": "agent", "role": text(executor["role"], name)},
            }
        elif kind == "sequence-flow":
            form(child, kind, 4, 4)
            flows.append(
                {
                    "id": name,
                    "from": atom(tail[0], "symbol", name),
                    "to": atom(tail[1], "symbol", name),
                }
            )
        else:
            raise DefinitionError(name, "unsupported-form: " + kind)
    starts = [n for n, node in nodes.items() if node["kind"] == "start"]
    ends = [n for n, node in nodes.items() if node["kind"] == "end"]
    require(len(starts) == len(ends) == 1, "process", "expected-one-start-and-end")
    successors = {}
    predecessors = {}
    for flow in flows:
        a, b = flow["from"], flow["to"]
        require(a in nodes and b in nodes, flow["id"], "unknown-endpoint")
        require(
            a not in successors and b not in predecessors,
            flow["id"],
            "unsupported-parallelism",
        )
        require(a != ends[0] and b != starts[0], flow["id"], "invalid-direction")
        successors[a] = b
        predecessors[b] = a
    visited = set()
    steps = []
    current = starts[0]
    while current != ends[0]:
        require(
            current not in visited and current in successors,
            "process",
            "disconnected-or-cycle",
        )
        visited.add(current)
        node = nodes[current]
        if node["kind"] == "task":
            steps.append(
                {
                    "id": current,
                    "title": node["title"],
                    "description": "",
                    "needs": [steps[-1]["id"]] if steps else [],
                    "locator": current,
                }
            )
        current = successors[current]
    require(
        len(visited) + 1 == len(nodes) and bool(steps),
        "process",
        "disconnected-or-empty",
    )
    return {
        "steps": steps,
        "parameters": params,
        "description": "",
        "provenance": {
            "document_id": document_id,
            "namespace": ns,
            "process": proc,
            "title": title,
            "start": starts[0],
            "end": ends[0],
            "nodes": nodes,
            "flows": flows,
        },
        "edges": [
            {"from": f["from"], "to": f["to"], "locator": f["id"]}
            for f in flows
            if nodes[f["from"]]["kind"] == nodes[f["to"]]["kind"] == "task"
        ],
    }


def check_toml(value, depth=0):
    require(depth <= 32, "source", "nesting-limit")
    if isinstance(value, dict):
        for key, item in value.items():
            text(key, "source")
            check_toml(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            check_toml(item, depth + 1)
    elif isinstance(value, float):
        require(math.isfinite(value), "source", "nonfinite-number")
    elif isinstance(value, str):
        text(value, "source")


def validate_definition(args):
    keys(args, ("name", "source_id", "format", "source"), (), "arguments")
    alias(args["name"], "name")
    origin = text(args["source_id"], "source_id")
    require(0 < len(origin) <= 512, "source_id", "invalid-length")
    source = text(args["source"], "source")
    raw = source.encode("utf-8")
    require(len(raw) <= MAX_BYTES, "source", "size-limit")
    fmt = args["format"]
    require(fmt in FORMATS, "format", "unsupported-format")
    try:
        doc = (
            tomllib.loads(source) if fmt == "beads-toml" else Reader(source).document()
        )
        if fmt == "beads-toml":
            check_toml(doc)
        graph = (
            native(doc) if fmt == "pim-process-edn" else beads(doc, fmt == "beads-edn")
        )
    except (ValueError, RecursionError, OverflowError) as exc:
        raise DefinitionError("source", "malformed-document") from exc
    return {
        "profile": PROFILE,
        "format": fmt,
        "source_id": origin,
        "source": source,
        "digest": hashlib.sha256(raw).hexdigest(),
        "graph": graph,
    }
