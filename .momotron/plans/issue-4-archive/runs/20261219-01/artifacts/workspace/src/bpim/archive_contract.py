"""Version-one evidence and archive admission contract."""

import base64
import binascii
import hashlib

from psycopg.errors import ObjectNotInPrerequisiteState, ProgramLimitExceeded

from bpim.workflow import WorkflowError, resource, row_pin, write_resource

FORMAT_VERSION = 1
MAX_BLOB = 4 * 1024 * 1024
MAX_PACKAGE = 64 * 1024 * 1024


def register_blob(conn, case, principal, args, storage_root):
    try:
        data = base64.b64decode(args["base64"], validate=True)
    except (ValueError, binascii.Error) as exc:
        raise WorkflowError(400, "invalid-blob") from exc
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > MAX_BLOB:
        raise WorkflowError(413, "blob-size-limit")
    if len(data) != args["length"] or digest != args["digest"]:
        raise WorkflowError(400, "blob-mismatch")
    from bpim.archive_storage import ArchiveStorage

    ArchiveStorage(storage_root).put_blob(case["scope_id"], digest, data)
    conn.execute(
        "INSERT INTO bpim_scopes.blob VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
        (case["scope_id"], digest, len(data), data),
    )
    return {"$blob": {"digest": digest, "length": len(data)}}


def admitted_bounds(conn, case):
    """Return format-v1 conservative bounds from the common SQL inventory rule."""
    try:
        result = conn.execute(
            "SELECT bpim_scopes.admit_archive(%s, %s) AS bounds",
            (case["scope_id"], case["id"]),
        ).fetchone()
    except ObjectNotInPrerequisiteState as exc:
        raise WorkflowError(409, "missing-blob") from exc
    except ProgramLimitExceeded as exc:
        raise WorkflowError(409, "archive-size-limit") from exc
    if result is None:
        raise RuntimeError("Archive admission returned no result")
    return result["bounds"]


def tombstone(conn, case, principal, args):
    current = resource(conn, case["scope_id"], args["id"])
    if (
        current is None
        or current["type"] != "bpim/input"
        or current["body"].get("dispatch")
    ):
        raise WorkflowError(409, "not-disposable-input")
    if current["rev"] != args["expected_head"]:
        raise WorkflowError(409, "stale-head")
    return write_resource(
        conn,
        case["scope_id"],
        args["id"],
        "bpim/tombstone",
        {"previous": row_pin(current), "state": "retired"},
    )
