"""Portable, offline inspection format v1.

The manifest is canonical UTF-8 EDN (string-keyed maps, vectors and JSON scalar
values). The SHA-256 of its exact bytes is the inspection digest. Resource and
revision ordinals are assigned lexically over the original sealed inventory;
revision ordinals do not encode chronology. Definition step names are likewise
local ordinals. Only schema-defined relationships and enumerated metadata are
projected. Arbitrary content requires an explicit ``inspection`` object with
``data`` and ``blobs`` fields; both fields default to empty when omitted. A blob
in that list is mandatory for the public profile. All registered blobs and all
revision references remain in the inventory, including those kept private.
"""

import hashlib
import json
import math
import os
import re
import stat
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from bpim import BDP_REVISION
from bpim.archive_contract import FORMAT_VERSION, MAX_BLOB, MAX_PACKAGE
from bpim.definitions import FORMATS, PROFILE
from bpim.instances import COMPILER, TARGETS


class InspectionError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _require(condition, code="invalid-manifest"):
    if not condition:
        raise InspectionError(code)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _integer(value, minimum=0, maximum=None):
    return (
        type(value) is int
        and value >= minimum
        and (maximum is None or value <= maximum)
    )


def _map(value) -> dict:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise InspectionError("invalid-manifest")
    return value


def _vector(value):
    _require(isinstance(value, list))
    return value


def _keys(value, required, optional=()):
    _map(value)
    _require(set(required) <= value.keys() <= set(required) | set(optional))
    return value


def _json(value):
    try:
        return json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except TypeError, ValueError, UnicodeError, RecursionError:
        raise InspectionError("invalid-manifest") from None


# Canonical EDN uses one separating space, lexically sorted string keys, no
# commas, comments, tags, metadata, lists or symbols other than nil/booleans.
# The restricted reader never calls a general EDN tag handler. Its depth bound
# applies before recursion, and canonical reencoding rejects alternate forms.
_MAX_DEPTH = 64


def encode_manifest(manifest: dict) -> bytes:
    def encode(value, depth):
        _require(depth <= _MAX_DEPTH)
        if isinstance(value, dict):
            _map(value)
            return (
                "{"
                + " ".join(
                    encode(k, depth + 1) + " " + encode(value[k], depth + 1)
                    for k in sorted(value)
                )
                + "}"
            )
        if isinstance(value, list):
            return "[" + " ".join(encode(item, depth + 1) for item in value) + "]"
        if value is None:
            return "nil"
        if type(value) in (str, bool, int, float):
            _require(type(value) is not float or math.isfinite(value))
            return json.dumps(value, ensure_ascii=False, allow_nan=False)
        raise InspectionError("invalid-manifest")

    try:
        result = (encode(_map(manifest), 0) + "\n").encode("utf-8")
    except UnicodeError, ValueError, RecursionError:
        raise InspectionError("invalid-manifest") from None
    _require(len(result) <= MAX_PACKAGE, "archive-size-limit")
    return result


class _Reader:
    def __init__(self, source):
        self.source = source
        self.pos = 0
        self.decoder = json.JSONDecoder()

    def read(self, depth=0):
        _require(depth <= _MAX_DEPTH)
        while self.pos < len(self.source) and self.source[self.pos] == " ":
            self.pos += 1
        _require(self.pos < len(self.source))
        char = self.source[self.pos]
        if char in "[{":
            self.pos += 1
            end = "]" if char == "[" else "}"
            result = [] if char == "[" else {}
            while True:
                while self.pos < len(self.source) and self.source[self.pos] == " ":
                    self.pos += 1
                _require(self.pos < len(self.source))
                if self.source[self.pos] == end:
                    self.pos += 1
                    return result
                item = self.read(depth + 1)
                if isinstance(result, list):
                    result.append(item)
                else:
                    if not isinstance(item, str) or item in result:
                        raise InspectionError("invalid-manifest")
                    result[item] = self.read(depth + 1)
        if self.source.startswith("nil", self.pos):
            self.pos += 3
            return None
        _require(char in '"-0123456789tf')
        value, self.pos = self.decoder.raw_decode(self.source, self.pos)
        _require(type(value) in (str, bool, int, float))
        return value


def decode_manifest(data: bytes) -> dict:
    _require(isinstance(data, bytes))
    _require(len(data) <= MAX_PACKAGE, "archive-size-limit")
    try:
        reader = _Reader(data.decode("utf-8"))
        result = _map(reader.read())
        _require(encode_manifest(result) == data)
        return result
    except UnicodeError, ValueError, RecursionError, OverflowError:
        raise InspectionError("invalid-manifest") from None


def _blob(value):
    ref = _keys(value, ("digest", "length"))
    _require(
        _digest(ref["digest"]) and _integer(ref["length"], 0, MAX_BLOB), "invalid-blob"
    )
    return ref


def _blob_refs(value):
    """Recognize only the versioned attachment syntax, never paths or URLs."""
    if isinstance(value, dict):
        if "$blob" in value:
            yield _blob(value["$blob"])
        for item in value.values():
            yield from _blob_refs(item)
    elif isinstance(value, list):
        for item in value:
            yield from _blob_refs(item)


def _secret_values(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if (
                key.lower().replace("-", "_")
                in {
                    "token",
                    "token_hash",
                    "proof",
                    "bearer",
                    "authorization",
                    "secret",
                    "password",
                    "access_token",
                    "api_key",
                }
                and isinstance(item, str)
                and item
            ):
                yield item
            yield from _secret_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from _secret_values(item)


def _safe_release(value, markers):
    # Check decoded string keys and values as well as bytes. EDN/JSON escaping
    # must not hide a private identifier or an issued secret from this check.
    if isinstance(value, dict):
        for key, item in value.items():
            _safe_release(key, markers)
            _safe_release(item, markers)
    elif isinstance(value, list):
        for item in value:
            _safe_release(item, markers)
    elif isinstance(value, str):
        _safe_release(value.encode("utf-8"), markers)
    elif isinstance(value, bytes):
        _require(not any(marker in value for marker in markers), "unsafe-inspection")


def _release(body, kind):
    policy = body.get("inspection")
    if policy is None and kind == "evidence" and isinstance(body.get("data"), dict):
        policy = body["data"].get("inspection")
    if policy is None:
        return None
    _keys(policy, (), ("data", "blobs"))
    data = policy.get("data")
    refs = []
    for value in _vector(policy.get("blobs", [])):
        _keys(value, ("$blob",))
        refs.append(_blob(value["$blob"]))
    keys = {(ref["digest"], ref["length"]) for ref in refs}
    _require(len(keys) == len(refs))
    _require(
        all((ref["digest"], ref["length"]) in keys for ref in _blob_refs(data)),
        "unsafe-inspection",
    )
    return {
        "data": data,
        "blobs": [
            {"$blob": ref} for ref in sorted(refs, key=lambda ref: ref["digest"])
        ],
    }


_PIN_FIELDS = {
    "plan": {"formula_pins": ("workflow-definition", True)},
    "occurrence": {
        "plan": "plan",
        "inputs": ("input", True),
        "guidance": ("guidance", True),
        "dependencies": ("dependency", True),
        "proposal": "proposal",
        "evidence": "evidence",
        "decision": "decision",
        "outcome": "outcome",
        "bound_input": "input",
    },
    "attempt": {
        "occurrence": "occurrence",
        "plan": "plan",
        "inputs": ("input", True),
        "guidance": ("guidance", True),
        "active": "active-plan",
        "proposal": "proposal",
        "evidence": "evidence",
        "fix_outcome": "outcome",
    },
    "active-plan": {"plan": "plan", "proposal": "proposal", "decision": "decision"},
    "proposal": {
        "base": "active-plan",
        "plan": "plan",
        "policy": "policy",
        "obligations": ("occurrence", True),
        "evidence": "evidence",
        "attempt": "attempt",
        "decision": "decision",
    },
    "decision": {"proposal": "proposal", "base": "active-plan", "plan": "plan"},
    "evidence": {
        "attempt": "attempt",
        "refs": (("input", "guidance", "evidence"), True),
    },
    "outcome": {"attempt": "attempt", "evidence": "evidence", "proposal": "proposal"},
    "process-definition": {"definition": "workflow-definition"},
    "process-run": {"template": "process-definition", "plan": "plan"},
    "invocation": {"plan": "plan"},
    "tombstone": {"previous": "input"},
}
_ID_FIELDS = {
    "occurrence": {"proposal_id": "proposal", "fix": "occurrence"},
    "dependency": {
        "dependent": "occurrence",
        "prerequisite": "occurrence",
        "invocation": "invocation",
    },
    "process-run": {"invocation": "invocation"},
}
_TYPES = (
    set(_PIN_FIELDS)
    | set(_ID_FIELDS)
    | {"input", "guidance", "casefile", "policy", "workflow-definition"}
)
_STATES = {
    "occurrence": ("pending", "open", "rejected", "completed", "failed"),
    "proposal": ("pending", "approved", "rejected"),
    "tombstone": ("retired",),
    # Older providers persisted a summary state on process-run rows.
    "process-run": ("open", "complete", "completed", "failed"),
}
_REQUIRED = {
    "occurrence": ("state", "plan", "inputs", "guidance", "dependencies"),
    "attempt": ("occurrence", "plan", "inputs", "guidance", "generation"),
    "dependency": ("dependent", "prerequisite"),
    "active-plan": ("plan", "proposal", "decision"),
    "proposal": (
        "state",
        "base",
        "plan",
        "policy",
        "obligations",
        "generation",
        "gate",
    ),
    "decision": ("proposal", "base", "plan", "generation", "decision", "gate"),
    "evidence": ("attempt", "refs", "verdict", "commit"),
    "outcome": ("attempt", "evidence", "verdict", "commit"),
    "workflow-definition": ("profile", "format", "digest", "graph"),
    "process-definition": ("compiler", "definition", "graph"),
    "process-run": ("steps",),
    "invocation": (
        "invocation",
        "definition",
        "target",
        "run",
        "template",
        "plan",
        "steps",
        "source",
    ),
    "tombstone": ("previous", "state"),
}
_NULL_PINS = {"proposal", "decision", "evidence", "attempt"}


class _Projection:
    def __init__(self, revisions, heads, aliases, identity, address=None, public=False):
        self.revisions = revisions
        self.heads = heads
        self.aliases = aliases
        self.identity = identity
        self.address = address
        self.public = public
        self.steps = {}
        for key, row in revisions.items():
            if row["type"] == "bpim/workflow-definition":
                names = [
                    step["id"] for step in _vector(_map(row["body"]["graph"])["steps"])
                ]
                _require(
                    all(isinstance(name, str) for name in names)
                    and len(set(names)) == len(names)
                )
                self.steps[key] = {
                    name: name if public else f"s/{i}"
                    for i, name in enumerate(sorted(names), 1)
                }
                if public:
                    _require(set(names) == {f"s/{i}" for i in range(1, len(names) + 1)})

    def pin(self, value, kinds=None):
        _keys(value, ("id", "rev"), () if self.public else ("scope",))
        _require(all(isinstance(item, str) for item in value.values()), "foreign-pin")
        _require("scope" not in value or value["scope"] == self.address, "foreign-pin")
        key = (value["id"], value["rev"])
        _require(key in self.revisions, "foreign-pin")
        self.kind(self.revisions[key], kinds)
        alias, ordinal = self.aliases[key]
        return {"id": alias, "rev": ordinal}

    @staticmethod
    def kind(row, kinds):
        if kinds is not None:
            if isinstance(kinds, str):
                kinds = (kinds,)
            _require(row["type"][5:] in kinds, "foreign-pin")

    def identifier(self, value, kinds=None):
        _require(isinstance(value, str) and value in self.heads, "foreign-pin")
        return self.pin({"id": value, "rev": self.heads[value]}, kinds)["id"]

    def row(self, pin):
        self.pin(pin)
        return self.revisions[pin["id"], pin["rev"]]

    def invocation(self, value):
        self.identifier(value, "invocation")
        return self.revisions[value, self.heads[value]]["body"]

    def step(self, definition, name):
        self.pin(definition, "workflow-definition")
        mapping = self.steps[definition["id"], definition["rev"]]
        _require(isinstance(name, str) and name in mapping, "foreign-pin")
        return mapping[name]

    def graph(self, graph, definition):
        def step(name):
            return self.step(definition, name)

        return {
            "steps": [
                {
                    "id": step(item["id"]),
                    "needs": [step(name) for name in _vector(item["needs"])],
                }
                for item in _vector(graph["steps"])
            ],
            "edges": [
                {"from": step(item["from"]), "to": step(item["to"])}
                for item in _vector(graph["edges"])
            ],
        }

    def dispatch(self, body, invocation=False):
        definition = body["definition"]
        result = {
            "invocation": self.identifier(body["invocation"], "invocation"),
            "definition": self.pin(definition, "workflow-definition"),
            "target": body["target"],
            "template": None
            if body["template"] is None
            else self.pin(body["template"], "process-definition"),
            "run": None,
        }
        _require(result["target"] in TARGETS)
        if body["run"] is not None:
            result["run"] = (
                self.pin(body["run"], "process-run")
                if invocation
                else self.identifier(body["run"], "process-run")
            )
        _require(
            (result["target"] == "process")
            == (result["run"] is not None and result["template"] is not None)
        )
        _require(
            result["target"] == "process"
            or (result["run"] is None and result["template"] is None)
        )
        if not invocation:
            result["step"] = self.step(definition, body["step"])
        return result

    def mapping(self, body, definition):
        result = {}
        for name, entry in _map(body["steps"]).items():
            item = {
                "occurrence": self.pin(entry["occurrence"], "occurrence"),
                "input": self.pin(entry["input"], "input"),
                "state": entry["state"],
            }
            _require(item["state"] in _STATES["occurrence"])
            if "outcome" in entry:
                item["outcome"] = self.pin(entry["outcome"], "outcome")
            result[self.step(definition, name)] = item
        return result

    def body(self, row):
        kind = row["type"].removeprefix("bpim/")
        _require(row["type"] == f"bpim/{kind}" and kind in _TYPES)
        body = _map(row["body"])
        _require(set(_REQUIRED.get(kind, ())) <= body.keys())
        result = {}
        for name, spec in _PIN_FIELDS.get(kind, {}).items():
            if name not in body:
                continue
            value = body[name]
            if isinstance(spec, tuple) and spec[-1] is True:
                result[name] = [self.pin(pin, spec[0]) for pin in _vector(value)]
            elif value is None and (
                name in _NULL_PINS or (kind == "active-plan" and name == "plan")
            ):
                result[name] = None
            else:
                result[name] = self.pin(value, spec)
        for name, spec in _ID_FIELDS.get(kind, {}).items():
            if name in body:
                result[name] = self.identifier(body[name], spec)
        for name, choices in (
            ("state", _STATES.get(kind, ())),
            (
                "verdict",
                ("passed", "failed") if kind in ("evidence", "outcome") else (),
            ),
            ("role", ("fix", "retest") if kind in ("occurrence", "attempt") else ()),
            ("decision", ("approve", "reject") if kind == "decision" else ()),
            ("profile", (PROFILE,) if kind == "workflow-definition" else ()),
            ("format", FORMATS if kind == "workflow-definition" else ()),
            ("compiler", (COMPILER,) if kind == "process-definition" else ()),
        ):
            if choices and name in body:
                _require(body[name] in choices)
                result[name] = body[name]
        if kind in ("attempt", "proposal", "decision") and "generation" in body:
            _require(_integer(body["generation"], 1, self.identity["generation"]))
            result["generation"] = body["generation"]
        if kind in ("evidence", "outcome", "attempt"):
            for name in ("expected_commit",) if kind == "attempt" else ("commit",):
                if name in body:
                    _require(
                        isinstance(body[name], str)
                        and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", body[name])
                    )
                    result[name] = body[name]
        if kind == "attempt":
            for name in ("acquired_at", "initial_deadline"):
                if name in body:
                    value = body[name]
                    _require(
                        isinstance(value, str)
                        and re.fullmatch(
                            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)",
                            value,
                        )
                    )
                    datetime.fromisoformat(value)
                    result[name] = value
        if kind in ("proposal", "decision"):
            _require(type(_map(body["gate"])["required"]) is bool)
            result["gate"] = {"required": body["gate"]["required"]}
        if kind == "workflow-definition":
            _require(_digest(body["digest"]))
            result["digest"] = body["digest"]
            result["graph"] = self.graph(
                body["graph"], {"id": row["id"], "rev": row["rev"]}
            )
        if kind == "process-definition":
            result["graph"] = self.graph(body["graph"], body["definition"])
        if (
            kind in ("input", "occurrence", "attempt", "outcome")
            and "dispatch" in body
            and (kind != "input" or self.public or row["id"].startswith("bound/"))
        ):
            dispatch = body["dispatch"]
            result["dispatch"] = self.dispatch(dispatch)
            if kind == "input":
                step = body["step"]
                result["step"] = {
                    "id": self.step(dispatch["definition"], step["id"]),
                    "needs": [
                        self.step(dispatch["definition"], name)
                        for name in _vector(step["needs"])
                    ],
                }
        if kind == "dependency" and "invocation" in body:
            definition = self.invocation(body["invocation"])["definition"]
            source = body["source"]
            result["source"] = {
                "from": self.step(definition, source["from"]),
                "to": self.step(definition, source["to"]),
            }
        if kind == "invocation":
            result.update(self.dispatch(body, invocation=True))
            result["steps"] = self.mapping(body, body["definition"])
            source = body["source"]
            _require(source["format"] in FORMATS and _digest(source["digest"]))
            result["source"] = {"format": source["format"], "digest": source["digest"]}
        if kind == "process-run":
            if "template" in body:
                definition = self.row(body["template"])["body"]["definition"]
                result["steps"] = self.mapping(body, definition)
            else:
                _require(body["steps"] == {})  # Legacy summary without a template.
                result["steps"] = {}
        release = _release(body, kind)
        if release is not None:
            result["inspection"] = release
        return result


_FRAME_PINS = {
    "attempt": "attempt",
    "occurrence": "occurrence",
    "outcome": "outcome",
    "evidence": "evidence",
    "proposal": "proposal",
    "active": "active-plan",
    "run": "process-run",
    "invocation": "invocation",
    "decision": "decision",
}
_FRAME_TABLES = (
    "resource",
    "resource_revision",
    "lease",
    "completion",
    "worker",
    "workflow_request",
    "create_request",
    "blob",
    "direct_revision",
    "lifecycle_request",
)
_FRAME_KINDS = {"baseline", "closed", "sealed"} | {
    f"{table}:{op}" for table in _FRAME_TABLES for op in ("insert", "update", "delete")
}
_OPERATIONS = {
    "grant-worker",
    "put-revision",
    "create-occurrence",
    "add-dependency",
    "claim",
    "heartbeat",
    "release",
    "configure-policy",
    "propose-plan",
    "decide-plan",
    "complete",
    "publish-definition",
    "invoke-definition",
    "register-blob",
    "tombstone",
    "close",
    "seal",
}


def _frame(row, projection):
    detail = _map(row["detail"])
    sequence = row["sequence"]
    kind = row["kind"]
    _require(kind in _FRAME_KINDS and _integer(sequence, 1))
    _require(
        detail["case_id"] == projection.identity["case_id"]
        and _integer(detail["generation"], 1, projection.identity["generation"])
    )
    previous = detail["previous_sequence"]
    _require(
        previous is None
        if sequence == 1
        else _integer(previous, 1) and previous == sequence - 1
    )
    result = {
        key: detail[key] for key in ("case_id", "generation", "previous_sequence")
    }
    if kind in ("closed", "sealed"):
        if projection.public and "cause" in detail:
            cause = _keys(detail["cause"], ("digest", "length"))
            _require(
                _digest(cause["digest"]) and _integer(cause["length"], 0, MAX_PACKAGE)
            )
            result["cause"] = cause
        elif not projection.public and "decision" in detail:
            decision = _map(detail["decision"])
            _require(
                decision["scope_id"] == projection.identity["scope_id"], "foreign-owner"
            )
            source = _json(decision)
            result["cause"] = {"digest": _sha(source), "length": len(source)}
    if kind == "baseline":
        _require(detail["history_order"] == "unavailable")
        result["history_order"] = "unavailable"
        result["heads"] = {}
        for resource_id, rev in _map(detail["heads"]).items():
            pin = projection.pin({"id": resource_id, "rev": rev})
            result["heads"][pin["id"]] = pin["rev"]
    if "id" in detail:
        pin = projection.pin({"id": detail["id"], "rev": detail["rev"]})
        result.update(pin)
        if "type" in detail:
            _require(
                projection.row({"id": detail["id"], "rev": detail["rev"]})["type"]
                == detail["type"]
            )
            result["type"] = detail["type"]
        if "previous_rev" in detail:
            result["previous_rev"] = projection.pin(
                {"id": detail["id"], "rev": detail["previous_rev"]}
            )["rev"]
    for name, expected in (("attempt_id", "attempt"), ("occurrence_id", "occurrence")):
        if name in detail:
            result[name] = projection.identifier(detail[name], expected)
    if "operation" in detail:
        _require(detail["operation"] in _OPERATIONS)
        result["operation"] = detail["operation"]
    if "digest" in detail:
        _require(_digest(detail["digest"]))
        result["digest"] = detail["digest"]
    if "pins" in detail:
        pins = _map(detail["pins"])
        _require(pins.keys() <= _FRAME_PINS.keys())
        result["pins"] = {
            key: projection.pin(value, _FRAME_PINS[key]) for key, value in pins.items()
        }
    return {"sequence": sequence, "kind": kind, "detail": result}


def _identity(value):
    _keys(value, ("case_id", "scope_id", "generation", "cut"))
    _require(
        all(
            isinstance(value[k], str)
            and 0 < len(value[k]) <= 200
            and "\x00" not in value[k]
            for k in ("case_id", "scope_id")
        )
    )
    _require(
        _integer(value["generation"], 1, 2**31 - 1)
        and _integer(value["cut"], 1, 2**63 - 1)
    )
    return dict(value)


def _check_heads(revisions, heads):
    _require(set(heads) == {key[0] for key in revisions})
    types = defaultdict(set)
    tombstones = defaultdict(list)
    for (resource_id, rev), row in revisions.items():
        types[resource_id].add(row["type"])
        if row["type"] == "bpim/tombstone":
            tombstones[resource_id].append(rev)
    for resource_id, rev in heads.items():
        _require((resource_id, rev) in revisions)
        _require(
            len(types[resource_id]) == 1
            or types[resource_id] == {"bpim/input", "bpim/tombstone"}
        )
        if tombstones[resource_id]:
            _require(
                tombstones[resource_id] == [rev]
                and types[resource_id] == {"bpim/input", "bpim/tombstone"}
            )
            previous = revisions[resource_id, rev]["body"]["previous"]
            _require(previous["id"] == resource_id)


def _check_frames(frames, projection, blobs):
    heads = {}
    recorded = set()
    baseline = False
    pending = None
    _require(
        len(frames) == projection.identity["cut"] and frames[-1]["kind"] == "sealed"
    )
    for sequence, row in enumerate(frames, 1):
        _require(row["sequence"] == sequence and row == _frame(row, projection))
        detail, kind = row["detail"], row["kind"]
        if pending is not None:
            _require(kind == "resource_revision:insert")
        if kind == "baseline":
            _require(sequence == 1)
            heads = dict(detail["heads"])
            baseline = True
        elif kind in ("resource:insert", "resource:update"):
            resource_id, rev = detail["id"], detail["rev"]
            if kind == "resource:insert":
                _require(resource_id not in heads and "previous_rev" not in detail)
            else:
                _require(
                    heads.get(resource_id) == detail["previous_rev"]
                    and rev != detail["previous_rev"]
                )
            if detail["type"] == "bpim/tombstone":
                previous = projection.row({"id": resource_id, "rev": rev})["body"][
                    "previous"
                ]
                _require(previous == {"id": resource_id, "rev": detail["previous_rev"]})
            heads[resource_id] = rev
            pending = (resource_id, rev)
        elif kind == "resource_revision:insert":
            key = (detail["id"], detail["rev"])
            _require(key == pending and key not in recorded and "type" in detail)
            recorded.add(key)
            pending = None
        elif kind.startswith(("resource:", "resource_revision:")):
            raise InspectionError("invalid-manifest")
        elif kind == "sealed":
            _require(
                sequence == projection.identity["cut"]
                and detail["generation"] == projection.identity["generation"]
            )
        if "digest" in detail:
            _require(detail["digest"] in blobs, "missing-blob")
    _require(heads == projection.heads and pending is None)
    if not baseline:
        _require(recorded == projection.revisions.keys())


def _check_relationships(projection):
    """Cross-check generated topology and immutable dispatch ownership."""
    for (resource_id, rev), row in projection.revisions.items():
        body = row["body"]
        kind = row["type"][5:]
        if kind == "workflow-definition":
            graph = body["graph"]
            needs = [
                (prerequisite, step["id"])
                for step in graph["steps"]
                for prerequisite in step["needs"]
            ]
            edges = [(edge["from"], edge["to"]) for edge in graph["edges"]]
            _require(
                len(needs) == len(set(needs)) == len(edges) == len(set(edges))
                and set(needs) == set(edges)
            )
        if kind == "process-definition":
            _require(
                body["graph"] == projection.row(body["definition"])["body"]["graph"]
            )
        if kind == "invocation":
            _require(body["invocation"] == resource_id)
            definition = projection.row(body["definition"])["body"]
            _require(
                body["source"] == {key: definition[key] for key in ("format", "digest")}
            )
            _require(
                set(body["steps"])
                == {step["id"] for step in definition["graph"]["steps"]}
            )
            for step, mapping in body["steps"].items():
                occurrence = projection.row(mapping["occurrence"])["body"]
                bound = projection.row(mapping["input"])["body"]
                _require(
                    occurrence["dispatch"]["invocation"]
                    == bound["dispatch"]["invocation"]
                    == resource_id
                )
                _require(
                    occurrence["dispatch"]["step"] == bound["dispatch"]["step"] == step
                )
                _require(
                    mapping["state"] == occurrence["state"]
                    and mapping.get("outcome") == occurrence.get("outcome")
                )
            if body["template"] is not None:
                _require(
                    projection.row(body["template"])["body"]["definition"]
                    == body["definition"]
                )
                run = projection.row(body["run"])["body"]
                _require(
                    run["template"] == body["template"]
                    and run["invocation"] == resource_id
                    and run["steps"] == body["steps"]
                    and run["plan"] == body["plan"]
                )
        if kind == "process-run" and "template" in body:
            invocation = projection.invocation(body["invocation"])
            _require(
                body["template"] == invocation["template"]
                and body["plan"] == invocation["plan"]
                and invocation["run"]["id"] == resource_id
            )
            _require(set(body["steps"]) == set(invocation["steps"]))
            for step, mapping in body["steps"].items():
                first = invocation["steps"][step]
                _require(
                    mapping["input"] == first["input"]
                    and mapping["occurrence"]["id"] == first["occurrence"]["id"]
                )
                occurrence = projection.row(mapping["occurrence"])["body"]
                _require(
                    mapping["state"] == occurrence["state"]
                    and mapping.get("outcome") == occurrence.get("outcome")
                )
        if "dispatch" in body:
            dispatch = body["dispatch"]
            invocation = projection.invocation(dispatch["invocation"])
            _require(
                all(
                    dispatch[name] == invocation[name]
                    for name in ("definition", "target", "template")
                )
            )
            _require(
                dispatch["run"]
                == (invocation["run"]["id"] if invocation["run"] else None)
            )
            mapping = invocation["steps"][dispatch["step"]]
            if kind == "input":
                _require(
                    mapping["input"] == {"id": resource_id, "rev": rev}
                    and body["step"]["id"] == dispatch["step"]
                )
            elif kind == "occurrence":
                _require(
                    mapping["occurrence"]["id"] == resource_id
                    and body["bound_input"] == mapping["input"]
                    and mapping["input"] in body["inputs"]
                )
            elif kind == "attempt":
                _require(body["occurrence"]["id"] == mapping["occurrence"]["id"])
            elif kind == "outcome":
                _require(
                    projection.row(body["attempt"])["body"]["dispatch"] == dispatch
                )
        if kind == "dependency" and "invocation" in body:
            invocation = projection.invocation(body["invocation"])
            source = body["source"]
            _require(
                body["prerequisite"]
                == invocation["steps"][source["from"]]["occurrence"]["id"]
                and body["dependent"]
                == invocation["steps"][source["to"]]["occurrence"]["id"]
            )
        if kind == "attempt":
            occurrence = projection.row(body["occurrence"])["body"]
            _require(
                all(
                    body[name] == occurrence[name]
                    for name in ("plan", "inputs", "guidance")
                )
            )
        if kind == "outcome":
            evidence = projection.row(body["evidence"])["body"]
            _require(
                all(
                    body[name] == evidence[name]
                    for name in ("attempt", "commit", "verdict")
                )
            )
        if kind == "occurrence" and "outcome" in body:
            outcome = projection.row(body["outcome"])["body"]
            attempt = projection.row(outcome["attempt"])["body"]
            _require(attempt["occurrence"]["id"] == resource_id)
            _require(
                body["state"]
                == ("completed" if outcome["verdict"] == "passed" else "failed")
            )


def _guard_errors(function):
    """Translate malformed input without exposing raw caller content."""
    from functools import wraps

    @wraps(function)
    def guarded(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except InspectionError:
            raise
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            IndexError,
            RecursionError,
            OverflowError,
        ):
            raise InspectionError("invalid-manifest") from None

    return guarded


@_guard_errors
def build_inspection(
    identity: dict, tables: dict[str, list[dict]], blobs: dict[str, bytes], forbidden=()
) -> tuple[dict, dict[str, bytes], dict]:
    identity = _identity(identity)
    scope_id, case_id = identity["scope_id"], identity["case_id"]
    for name, rows in tables.items():
        for row in rows:
            if name in ("casefile", "scope"):
                _require(
                    row["id"] == (case_id if name == "casefile" else scope_id),
                    "foreign-owner",
                )
            elif name in (
                "worker",
                "workflow_request",
                "create_request",
                "lifecycle_request",
            ):
                _require(row["case_id"] == case_id, "foreign-owner")
            else:
                _require(row["scope_id"] == scope_id, "foreign-owner")
    _require(
        len(tables["casefile"])
        == len(tables["scope"])
        == len(tables["scope_counter"])
        == 1
    )
    case = tables["casefile"][0]
    _require(
        case["scope_id"] == scope_id
        and case["generation"] == identity["generation"]
        and case["cut"] == identity["cut"]
        and case["state"] == "sealed",
        "foreign-owner",
    )
    _require(tables["scope_counter"][0]["sequence"] == identity["cut"])
    revisions = {}
    groups = defaultdict(list)
    for row in tables["resource_revision"]:
        key = (row["id"], row["rev"])
        _require(
            all(isinstance(item, str) and item for item in key) and key not in revisions
        )
        revisions[key] = row
        groups[row["id"]].append(row["rev"])
    heads = {}
    for row in tables["resource"]:
        _require(
            row["id"] not in heads and revisions.get((row["id"], row["rev"])) == row
        )
        heads[row["id"]] = row["rev"]
    _check_heads(revisions, heads)
    for row in tables["direct_revision"]:
        recorded = revisions[row["id"], row["rev"]]
        _require(recorded["type"] == "bpim/input" and recorded["body"] == row["body"])
    reverse, aliases = {}, {}
    for i, resource_id in enumerate(sorted(groups), 1):
        alias = f"r/{i}"
        revs = {}
        for j, rev in enumerate(sorted(groups[resource_id]), 1):
            ordinal = f"v/{j}"
            aliases[resource_id, rev] = (alias, ordinal)
            revs[ordinal] = rev
        reverse[alias] = {"id": resource_id, "revisions": revs}
    secrets = set(forbidden)
    for rows in tables.values():
        for row in rows:
            secrets.update(_secret_values(row))
    secret_markers = {value.encode("utf-8") for value in secrets if value}
    private_markers = secret_markers | {
        part.encode("utf-8") for key in revisions for part in key
    }
    registered = {}
    for row in tables["blob"]:
        ref = _blob({key: row[key] for key in ("digest", "length")})
        digest, length = ref["digest"], ref["length"]
        _require(digest not in registered)
        _require(digest in blobs, "missing-blob")
        data = blobs[digest]
        _require(
            isinstance(data, bytes) and len(data) == length and _sha(data) == digest,
            "blob-mismatch",
        )
        registered[digest] = {**ref, "owners": [], "member": None}
    _require(set(blobs) == set(registered), "foreign-owner")
    for rows in tables.values():
        for ref in _blob_refs(rows):
            _require(
                ref["digest"] in registered
                and registered[ref["digest"]]["length"] == ref["length"],
                "missing-blob",
            )
    projection = _Projection(revisions, heads, aliases, identity, case["address"])
    public_revisions, members = [], {}
    for key, row in sorted(revisions.items()):
        pin = projection.pin({"id": key[0], "rev": key[1]})
        source = _json(row["body"])
        body = projection.body(row)
        refs = {ref["digest"]: ref for ref in _blob_refs(row["body"])}
        release = body.get("inspection")
        if release is not None:
            _safe_release(release["data"], private_markers)
            _safe_release(_json(release["data"]), private_markers)
            for value in release["blobs"]:
                ref = value["$blob"]
                digest = ref["digest"]
                _safe_release(blobs[digest], private_markers)
                member = _member_name(digest)
                members[member] = blobs[digest]
                registered[digest]["member"] = member
        for digest in sorted(refs):
            registered[digest]["owners"].append(pin)
        public_revisions.append(
            {
                **pin,
                "type": row["type"],
                "body": body,
                "body_digest": _sha(source),
                "body_length": len(source),
                "attachments": [refs[digest] for digest in sorted(refs)],
            }
        )
    manifest = {
        "version": FORMAT_VERSION,
        "profile": "inspection",
        "provider": "bpim.postgresql/1",
        "source": {"inventory_schema": 1, "bdp_revision": BDP_REVISION},
        "identity": identity,
        "heads": {
            aliases[resource_id, rev][0]: aliases[resource_id, rev][1]
            for resource_id, rev in heads.items()
        },
        "revisions": public_revisions,
        "frames": [
            _frame(row, projection)
            for row in sorted(tables["journal"], key=lambda row: row["sequence"])
        ],
        "blobs": [registered[digest] for digest in sorted(registered)],
    }
    _validate_manifest(manifest)
    encoded = encode_manifest(manifest)
    _require(
        len(encoded) + sum(map(len, members.values())) <= MAX_PACKAGE,
        "archive-size-limit",
    )
    _safe_release(manifest, secret_markers)
    _safe_release(encoded, secret_markers)
    return manifest, members, reverse


def _member_name(digest):
    return f"blob-{digest}.bin"


def _validate_manifest(manifest):
    _keys(
        manifest,
        (
            "version",
            "profile",
            "provider",
            "source",
            "identity",
            "heads",
            "revisions",
            "frames",
            "blobs",
        ),
    )
    _require(
        type(manifest["version"]) is int
        and manifest["version"] == FORMAT_VERSION
        and manifest["profile"] == "inspection"
        and manifest["provider"] == "bpim.postgresql/1"
        and manifest["source"] == {"inventory_schema": 1, "bdp_revision": BDP_REVISION},
        "unsupported-version",
    )
    identity = _identity(manifest["identity"])
    heads = _map(manifest["heads"])
    revisions, aliases = {}, {}
    grouped = defaultdict(set)
    attachments = defaultdict(list)
    required = set()
    for row in _vector(manifest["revisions"]):
        _keys(
            row,
            ("id", "rev", "type", "body", "body_digest", "body_length", "attachments"),
        )
        key = (row["id"], row["rev"])
        _require(all(isinstance(item, str) for item in key) and key not in revisions)
        _require(
            _digest(row["body_digest"]) and _integer(row["body_length"], 0, MAX_PACKAGE)
        )
        revisions[key] = row
        aliases[key] = key
        grouped[key[0]].add(key[1])
        refs = [_blob(ref) for ref in _vector(row["attachments"])]
        digests = [ref["digest"] for ref in refs]
        _require(digests == sorted(set(digests)))
        for ref in refs:
            attachments[ref["digest"]].append(
                ({"id": key[0], "rev": key[1]}, ref["length"])
            )
        release = _release(row["body"], row["type"][5:])
        if release is not None:
            for value in release["blobs"]:
                ref = value["$blob"]
                _require(ref in refs, "missing-blob")
                required.add(ref["digest"])
    _require(set(grouped) == {f"r/{i}" for i in range(1, len(grouped) + 1)})
    _require(
        list(revisions)
        == [
            (f"r/{i}", f"v/{j}")
            for i in range(1, len(grouped) + 1)
            for j in range(1, len(grouped[f"r/{i}"]) + 1)
        ]
    )
    for revs in grouped.values():
        _require(revs == {f"v/{i}" for i in range(1, len(revs) + 1)})
    _check_heads(revisions, heads)
    projection = _Projection(revisions, heads, aliases, identity, public=True)
    for row in revisions.values():
        _require(row["body"] == projection.body(row))
    _check_relationships(projection)
    inventory, members = {}, {}
    for blob in _vector(manifest["blobs"]):
        _keys(blob, ("digest", "length", "owners", "member"))
        _blob({key: blob[key] for key in ("digest", "length")})
        digest, length = blob["digest"], blob["length"]
        _require(digest not in inventory)
        inventory[digest] = length
        _require(
            blob["owners"] == [pin for pin, _ in attachments[digest]]
            and all(size == length for _, size in attachments[digest])
        )
        if digest in required:
            _require(blob["member"] == _member_name(digest), "missing-blob")
            members[blob["member"]] = (digest, length)
        else:
            _require(blob["member"] is None)
    _require(attachments.keys() <= inventory.keys(), "missing-blob")
    _require(list(inventory) == sorted(inventory))
    _check_frames(_vector(manifest["frames"]), projection, inventory)
    return members


def _read_member(directory_fd, name, maximum, expected_length=None):
    try:
        fd = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _require(stat.S_ISREG(info.st_mode), "invalid-member")
            _require(info.st_size <= maximum, "archive-size-limit")
            _require(
                expected_length is None or info.st_size == expected_length,
                "blob-mismatch",
            )
            data = stream.read(info.st_size + 1)
            _require(len(data) == info.st_size, "invalid-member")
            return data
    except FileNotFoundError:
        raise InspectionError("missing-member") from None
    except OSError:
        raise InspectionError("invalid-member") from None


@_guard_errors
def verify_inspection(
    directory: Path, expected_digest: str | None = None, max_size: int = MAX_PACKAGE
) -> dict:
    """Independently verify a directory, including every declared public byte."""
    _require(_integer(max_size, 1, MAX_PACKAGE), "archive-size-limit")
    _require(expected_digest is None or _digest(expected_digest), "invalid-digest")
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise InspectionError("invalid-member") from None
    try:
        encoded = _read_member(fd, "manifest.edn", max_size)
        _require(
            expected_digest is None or _sha(encoded) == expected_digest,
            "digest-mismatch",
        )
        manifest = decode_manifest(encoded)
        members = _validate_manifest(manifest)
        expected = {"manifest.edn", *members}
        names = set(os.listdir(fd))
        _require(expected <= names, "missing-member")
        _require(names == expected, "invalid-member")
        _require(
            len(encoded) + sum(length for _, length in members.values()) <= max_size,
            "archive-size-limit",
        )
        for name, (digest, length) in members.items():
            data = _read_member(fd, name, MAX_BLOB, length)
            _require(_sha(data) == digest, "blob-mismatch")
        _require(set(os.listdir(fd)) == expected, "invalid-member")
        return manifest
    except OSError:
        raise InspectionError("invalid-member") from None
    finally:
        os.close(fd)
