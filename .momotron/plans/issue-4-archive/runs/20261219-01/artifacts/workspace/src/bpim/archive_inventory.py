"""Exact provider inventory and relational checks for the resumable profile."""

import json
from collections import defaultdict

from bpim.archive_contract import MAX_BLOB
from bpim.archive_storage import ArchiveError, digest_value, sha256

# These are the version-one source relations, not the archive control catalog.
# Primary keys identify duplicates and the column sets are the portable contract.
TABLES = {
    "scope": ("id", "id"),
    "casefile": ("id scope_id address owner generation state cut", "id"),
    "scope_counter": ("scope_id sequence", "scope_id"),
    "resource": ("scope_id id rev type body", "scope_id id"),
    "resource_revision": ("scope_id id rev type body", "scope_id id rev"),
    "direct_revision": ("scope_id id generation rev body", "scope_id id rev"),
    "journal": ("scope_id sequence frame_id kind detail", "scope_id sequence"),
    "lease": (
        "scope_id occurrence_id generation worker attempt_id token_hash deadline",
        "scope_id occurrence_id",
    ),
    "completion": (
        "scope_id generation attempt_id occurrence_id worker token_hash submission result",
        "scope_id generation attempt_id",
    ),
    "worker": ("case_id principal", "case_id principal"),
    "create_request": (
        "principal request_id parameters case_id",
        "principal request_id",
    ),
    "workflow_request": (
        "case_id generation principal operation request_id arguments result",
        "case_id generation principal operation request_id",
    ),
    "lifecycle_request": (
        "case_id generation principal operation request_id arguments result",
        "case_id generation principal operation request_id",
    ),
    "blob": ("scope_id digest length", "scope_id digest"),
}


def canonical_json(value):
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def read_inventory(conn, case):
    conn.execute("SET LOCAL TIME ZONE 'UTC'")
    scope, case_id = case["scope_id"], case["id"]
    rows = conn.execute(
        """
        SELECT 'scope' AS relation, to_jsonb(t)::text AS row FROM bpim_scopes.scope t WHERE id = %(scope)s
        UNION ALL SELECT 'casefile', to_jsonb(t)::text FROM bpim_registry.casefile t WHERE id = %(case)s
        UNION ALL SELECT 'scope_counter', to_jsonb(t)::text FROM bpim_scopes.scope_counter t WHERE scope_id = %(scope)s
        UNION ALL SELECT 'resource', to_jsonb(t)::text FROM bpim_scopes.resource t WHERE scope_id = %(scope)s
        UNION ALL SELECT 'resource_revision', to_jsonb(t)::text FROM bpim_scopes.resource_revision t WHERE scope_id = %(scope)s
        UNION ALL SELECT 'direct_revision', to_jsonb(t)::text FROM bpim_scopes.direct_revision t WHERE scope_id = %(scope)s
        UNION ALL SELECT 'journal', to_jsonb(t)::text FROM bpim_scopes.journal t WHERE scope_id = %(scope)s
        UNION ALL SELECT 'lease', to_jsonb(t)::text FROM bpim_scopes.lease t WHERE scope_id = %(scope)s
        UNION ALL SELECT 'completion', to_jsonb(t)::text FROM bpim_scopes.completion t WHERE scope_id = %(scope)s
        UNION ALL SELECT 'worker', to_jsonb(t)::text FROM bpim_registry.worker t WHERE case_id = %(case)s
        UNION ALL SELECT 'create_request', to_jsonb(t)::text FROM bpim_registry.create_request t WHERE case_id = %(case)s
        UNION ALL SELECT 'workflow_request', to_jsonb(t)::text FROM bpim_registry.workflow_request t WHERE case_id = %(case)s
        UNION ALL SELECT 'lifecycle_request', to_jsonb(t)::text FROM bpim_registry.lifecycle_request t WHERE case_id = %(case)s
        UNION ALL SELECT 'blob', jsonb_build_object('scope_id', scope_id, 'digest', digest, 'length', length)::text FROM bpim_scopes.blob WHERE scope_id = %(scope)s
        ORDER BY relation, row
    """,
        {"scope": scope, "case": case_id},
    ).fetchall()
    raw = {table: [] for table in TABLES}
    for row in rows:
        raw[row["relation"]].append(row["row"])
    for entries in raw.values():
        entries.sort()
    return {
        name: [json.loads(row) for row in entries] for name, entries in raw.items()
    }, raw


def identity_for(case):
    return {
        "case_id": case["id"],
        "scope_id": case["scope_id"],
        "generation": case["generation"],
        "cut": case["cut"],
    }


def seal_bounds(tables):
    matches = [
        row["result"]["bounds"]
        for row in tables["lifecycle_request"]
        if row["operation"] == "seal"
    ]
    if len(matches) != 1 or set(matches[0]) != {"inspection", "resumable"}:
        raise ArchiveError("seal-inventory")
    return matches[0]


def attachment_refs(value):
    if isinstance(value, dict):
        if "$blob" in value:
            ref = value["$blob"]
            if (
                not isinstance(ref, dict)
                or set(ref) != {"digest", "length"}
                or not digest_value(ref["digest"])
                or type(ref["length"]) is not int
            ):
                raise ArchiveError("invalid-blob-reference")
            yield ref
        for item in value.values():
            yield from attachment_refs(item)
    elif isinstance(value, list):
        for item in value:
            yield from attachment_refs(item)


def check_tables(identity, tables, raw):
    if set(tables) != set(TABLES) or set(raw) != set(TABLES):
        raise ArchiveError("table-inventory")
    scope, case_id = identity["scope_id"], identity["case_id"]
    for name, (columns, keys) in TABLES.items():
        if not isinstance(tables[name], list) or not isinstance(raw[name], list):
            raise ArchiveError("table-inventory")
        if [json.loads(row) for row in raw[name]] != tables[name]:
            raise ArchiveError("row-inventory")
        seen = set()
        for row in tables[name]:
            if not isinstance(row, dict) or set(row) != set(columns.split()):
                raise ArchiveError("row-inventory")
            if (
                row.get("scope_id", scope) != scope
                or row.get("case_id", case_id) != case_id
            ):
                raise ArchiveError("foreign-row")
            key = tuple(row[column] for column in keys.split())
            if key in seen:
                raise ArchiveError("duplicate-row")
            seen.add(key)
    if tables["scope"] != [{"id": scope}] or len(tables["casefile"]) != 1:
        raise ArchiveError("case-inventory")
    case = tables["casefile"][0]
    if identity_for(case) != identity or case["state"] != "sealed":
        raise ArchiveError("case-inventory")
    if (
        len(tables["create_request"]) != 1
        or tables["create_request"][0]["principal"] != case["owner"]
    ):
        raise ArchiveError("factory-inventory")
    if tables["scope_counter"] != [{"scope_id": scope, "sequence": identity["cut"]}]:
        raise ArchiveError("cut-inventory")
    journal = sorted(tables["journal"], key=lambda row: row["sequence"])
    if (
        len(journal) != identity["cut"]
        or any(row["sequence"] != sequence for sequence, row in enumerate(journal, 1))
        or not journal
        or journal[-1]["kind"] != "sealed"
    ):
        raise ArchiveError("cut-inventory")
    if len({row["frame_id"] for row in journal}) != len(journal):
        raise ArchiveError("duplicate-frame")


def check_resources(tables):
    revisions = {(row["id"], row["rev"]): row for row in tables["resource_revision"]}
    heads = {row["id"]: row for row in tables["resource"]}
    if set(heads) != {key[0] for key in revisions} or any(
        revisions.get((row["id"], row["rev"])) != row for row in heads.values()
    ):
        raise ArchiveError("head-inventory")

    # User-defined body content is opaque. Structural provider links are checked
    # only in known provider fields and known pin-shaped values.
    def pins(value):
        if isinstance(value, dict):
            if set(value) == {"id", "rev"}:
                if (value["id"], value["rev"]) not in revisions:
                    raise ArchiveError("foreign-pin")
                return
            for key, item in value.items():
                if key not in (
                    "evidence",
                    "data",
                    "bindings",
                    "source",
                    "provenance",
                    "body",
                    "gate",
                    "gates",
                    "description",
                ):
                    pins(item)
        elif isinstance(value, list):
            for item in value:
                pins(item)

    for row in revisions.values():
        if row["type"] in (
            "bpim/input",
            "bpim/guidance",
            "bpim/casefile",
            "bpim/workflow-definition",
            "bpim/process-definition",
        ):
            continue
        if row["type"] == "bpim/plan":
            pins(row["body"].get("formula_pins", []))
        else:
            pins(row["body"])
    for row in tables["direct_revision"]:
        revision = revisions.get((row["id"], row["rev"]))
        if (
            revision is None
            or revision["type"] != "bpim/input"
            or revision["body"] != row["body"]
        ):
            raise ArchiveError("direct-inventory")
    return revisions, heads


def pinned_row(revisions, pin, kind, code):
    row = revisions.get((pin["id"], pin["rev"]))
    if row is None or row["type"] != f"bpim/{kind}":
        raise ArchiveError(code)
    return row


def check_receipts(tables, revisions, heads):
    accepted = {
        (row["generation"], row["attempt_id"]): row for row in tables["completion"]
    }
    seen = defaultdict(int)
    claim_proofs = set()
    for row in tables["workflow_request"]:
        args, result = row["arguments"], row["result"]
        if row["operation"] == "claim":
            attempt = result["attempt"]
            snapshot = pinned_row(revisions, attempt, "attempt", "claim-inventory")[
                "body"
            ]
            occurrence = pinned_row(
                revisions, args["occurrence"], "occurrence", "claim-inventory"
            )
            if (
                snapshot["occurrence"] != args["occurrence"]
                or snapshot["worker"] != row["principal"]
                or snapshot["generation"] != row["generation"]
                or snapshot["initial_deadline"] != result["deadline"]
                or any(
                    snapshot[name] != occurrence["body"][name]
                    for name in ("plan", "inputs", "guidance")
                )
            ):
                raise ArchiveError("claim-inventory")
            claim_proofs.add(
                (
                    row["generation"],
                    row["principal"],
                    attempt["id"],
                    sha256(result["token"].encode()),
                )
            )
        elif row["operation"] == "complete":
            key = (row["generation"], args["attempt_id"])
            completion = accepted.get(key)
            if (
                completion is None
                or completion["worker"] != row["principal"]
                or completion["occurrence_id"] != args["occurrence_id"]
                or completion["submission"] != args["submission"]
                or completion["result"] != result
                or completion["token_hash"] != sha256(args["token"].encode())
            ):
                raise ArchiveError("completion-inventory")
            outcome = pinned_row(
                revisions, result["outcome"], "outcome", "completion-inventory"
            )["body"]
            evidence = pinned_row(
                revisions, result["evidence"], "evidence", "completion-inventory"
            )["body"]
            occurrence = pinned_row(
                revisions, result["occurrence"], "occurrence", "completion-inventory"
            )["body"]
            attempt = pinned_row(
                revisions, outcome["attempt"], "attempt", "completion-inventory"
            )
            submission = args["submission"]
            if (
                attempt["id"] != args["attempt_id"]
                or attempt["body"]["occurrence"]["id"] != args["occurrence_id"]
                or result["occurrence"]["id"] != args["occurrence_id"]
                or outcome["evidence"] != result["evidence"]
                or occurrence["outcome"] != result["outcome"]
                or outcome["attempt"] != evidence["attempt"]
                or evidence["data"] != submission["evidence"]
                or evidence["refs"] != submission["refs"]
                or any(
                    evidence[name] != submission[name]
                    or outcome[name] != submission[name]
                    for name in ("commit", "verdict")
                )
            ):
                raise ArchiveError("completion-inventory")
            seen[key] += 1
    if set(seen) != set(accepted):
        raise ArchiveError("completion-inventory")
    for row in (*tables["lease"], *tables["completion"]):
        proof = (row["generation"], row["worker"], row["attempt_id"], row["token_hash"])
        if (
            proof not in claim_proofs
            or row["attempt_id"] not in heads
            or row["occurrence_id"] not in heads
            or heads[row["attempt_id"]]["type"] != "bpim/attempt"
            or heads[row["occurrence_id"]]["type"] != "bpim/occurrence"
            or heads[row["attempt_id"]]["body"]["occurrence"]["id"]
            != row["occurrence_id"]
        ):
            raise ArchiveError("acquisition-inventory")


def validate_inventory(identity, tables, raw, blobs):
    try:
        check_tables(identity, tables, raw)
        revisions, heads = check_resources(tables)
        check_receipts(tables, revisions, heads)
        declared = {row["digest"]: row["length"] for row in tables["blob"]}
        if set(declared) != set(blobs):
            raise ArchiveError("blob-inventory")
        for digest, data in blobs.items():
            if (
                not digest_value(digest)
                or len(data) != declared[digest]
                or len(data) > MAX_BLOB
                or sha256(data) != digest
            ):
                raise ArchiveError("blob-mismatch")
        for ref in attachment_refs(tables):
            if declared.get(ref["digest"]) != ref["length"]:
                raise ArchiveError("missing-blob")
        seal_bounds(tables)
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        raise ArchiveError("invalid-inventory") from exc
