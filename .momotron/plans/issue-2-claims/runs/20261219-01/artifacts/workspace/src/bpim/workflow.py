"""Casefile workflow operations. All mutable decisions use the registry row lock."""

import hashlib
import hmac
import secrets
from datetime import timedelta
from typing import TYPE_CHECKING
from uuid import uuid4

from psycopg.types.json import Jsonb

if TYPE_CHECKING:
    from bpim.store import Store


class WorkflowError(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(code)


def write_resource(conn, scope, resource_id, resource_type, body):
    """Append a revision and publish its current pointer in the same transaction."""
    rev = str(uuid4())
    conn.execute(
        "INSERT INTO bpim_scopes.resource VALUES (%s, %s, %s, %s, %s) "
        "ON CONFLICT (scope_id, id) DO UPDATE SET rev = EXCLUDED.rev, "
        "type = EXCLUDED.type, body = EXCLUDED.body",
        (scope, resource_id, rev, resource_type, Jsonb(body)),
    )
    conn.execute(
        "INSERT INTO bpim_scopes.resource_revision VALUES (%s, %s, %s, %s, %s)",
        (scope, resource_id, rev, resource_type, Jsonb(body)),
    )
    return {"id": resource_id, "rev": rev}


def resource(conn, scope, resource_id, rev=None):
    if rev is None:
        return conn.execute(
            "SELECT id, rev, type, body FROM bpim_scopes.resource "
            "WHERE scope_id = %s AND id = %s",
            (scope, resource_id),
        ).fetchone()
    return conn.execute(
        "SELECT id, rev, type, body FROM bpim_scopes.resource_revision "
        "WHERE scope_id = %s AND id = %s AND rev = %s",
        (scope, resource_id, rev),
    ).fetchone()


def db_now(conn):
    return conn.execute("SELECT clock_timestamp() AS now").fetchone()["now"]


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def lock_case(conn, principal, case_id):
    # Lock first, then evaluate authorization and generation using fresh statements.
    # Every supported case mutation (including a future completion) takes this lock.
    case = conn.execute(
        "SELECT * FROM bpim_registry.casefile WHERE id = %s FOR UPDATE",
        (case_id,),
    ).fetchone()
    if case is None or case["state"] != "active":
        raise WorkflowError(404, "resource-not-found")
    member = (
        conn.execute(
            "SELECT 1 FROM bpim_registry.worker WHERE case_id = %s AND principal = %s",
            (case_id, principal),
        ).fetchone()
        is not None
    )
    if case["owner"] != principal and not member:
        raise WorkflowError(404, "resource-not-found")
    return case, member


def descriptor(case):
    return {key: case[key] for key in ("id", "address", "generation", "state")}


def resolve_pin(conn, case, ref, kind):
    if ref.get("scope") not in (None, case["address"]):
        raise WorkflowError(404, "resource-not-found")
    row = resource(conn, case["scope_id"], ref["id"], ref["rev"])
    if row is None or row["type"] != f"bpim/{kind}":
        raise WorkflowError(404, "resource-not-found")
    return {"id": row["id"], "rev": row["rev"]}


def normalize_refs(case, operation, args):
    """Canonicalize explicitly local pins before comparing a keyed request."""
    if operation == "claim":
        refs = [args["occurrence"]]
    elif operation == "create-occurrence":
        refs = [args["plan"], *args["inputs"], *args["guidance"]]
    else:
        return args
    for ref in refs:
        if ref.get("scope") not in (None, case["address"]):
            raise WorkflowError(404, "resource-not-found")
        ref.pop("scope", None)
    return args


def occurrence(conn, scope, occurrence_id):
    row = resource(conn, scope, occurrence_id)
    if row is None or row["type"] != "bpim/occurrence":
        raise WorkflowError(404, "resource-not-found")
    return row


def blockers(conn, scope, occurrence_id):
    return conn.execute(
        """SELECT edge.id FROM bpim_scopes.resource edge
        LEFT JOIN bpim_scopes.resource prerequisite
          ON prerequisite.scope_id = edge.scope_id
          AND prerequisite.id = edge.body->>'prerequisite'
        WHERE edge.scope_id = %s AND edge.type = 'bpim/dependency'
          AND edge.body->>'dependent' = %s
          AND (prerequisite.type IS DISTINCT FROM 'bpim/occurrence'
            OR prerequisite.body->>'state' IS DISTINCT FROM 'completed')""",
        (scope, occurrence_id),
    ).fetchall()


def active_lease(conn, case, occurrence_id):
    return conn.execute(
        "SELECT * FROM bpim_scopes.lease WHERE scope_id = %s "
        "AND occurrence_id = %s AND generation = %s",
        (case["scope_id"], occurrence_id, case["generation"]),
    ).fetchone()


def is_ready(conn, case, row, now):
    if row["body"]["state"] != "open" or blockers(conn, case["scope_id"], row["id"]):
        return False
    lease = active_lease(conn, case, row["id"])
    return lease is None or lease["deadline"] <= now


def ready_on(conn, case):
    rows = conn.execute(
        "SELECT id, rev, body FROM bpim_scopes.resource "
        "WHERE scope_id = %s AND type = 'bpim/occurrence' ORDER BY id",
        (case["scope_id"],),
    ).fetchall()
    now = db_now(conn)
    return [
        {"id": row["id"], "rev": row["rev"]}
        for row in rows
        if is_ready(conn, case, row, now)
    ]


def grant_worker(conn, case, principal, args):
    conn.execute(
        "INSERT INTO bpim_registry.worker VALUES (%s, %s) ON CONFLICT DO NOTHING",
        (case["id"], args["worker"]),
    )
    return {"worker": args["worker"]}


def put_revision(conn, case, principal, args):
    scope = case["scope_id"]
    current = resource(conn, scope, args["id"])
    resource_type = f"bpim/{args['kind']}"
    if current is not None and current["type"] != resource_type:
        raise WorkflowError(409, "resource-conflict")
    return write_resource(conn, scope, args["id"], resource_type, args["body"])


def create_occurrence(conn, case, principal, args):
    scope = case["scope_id"]
    if resource(conn, scope, args["id"]) is not None:
        raise WorkflowError(409, "resource-conflict")
    body = {
        "state": "open",
        "plan": resolve_pin(conn, case, args["plan"], "plan"),
        "inputs": [resolve_pin(conn, case, ref, "input") for ref in args["inputs"]],
        "guidance": [
            resolve_pin(conn, case, ref, "guidance") for ref in args["guidance"]
        ],
        "dependencies": [],
    }
    return write_resource(conn, scope, args["id"], "bpim/occurrence", body)


def add_dependency(conn, case, principal, args):
    scope = case["scope_id"]
    dependent, prerequisite = args["dependent"], args["prerequisite"]
    row = occurrence(conn, scope, dependent)
    occurrence(conn, scope, prerequisite)
    if row["body"]["state"] != "open":
        raise WorkflowError(409, "occurrence-closed")
    edges = conn.execute(
        "SELECT body FROM bpim_scopes.resource "
        "WHERE scope_id = %s AND type = 'bpim/dependency'",
        (scope,),
    ).fetchall()
    graph = {}
    for edge in edges:
        body = edge["body"]
        graph.setdefault(body["dependent"], set()).add(body["prerequisite"])
    if prerequisite in graph.get(dependent, set()):
        raise WorkflowError(409, "duplicate-dependency")
    pending, visited = [prerequisite], set()
    while pending:
        node = pending.pop()
        if node == dependent:
            raise WorkflowError(409, "dependency-cycle")
        if node not in visited:
            visited.add(node)
            pending.extend(graph.get(node, ()))
    edge = write_resource(conn, scope, f"dependency/{uuid4()}", "bpim/dependency", args)
    # Link the edge from the dependent, so a scoped reader can traverse the graph.
    body = row["body"]
    body.setdefault("dependencies", []).append(edge)
    write_resource(conn, scope, dependent, "bpim/occurrence", body)
    return edge


def claim(conn, case, principal, args):
    scope = case["scope_id"]
    row = occurrence(conn, scope, args["occurrence"]["id"])
    # A candidate is advisory; every claim rechecks the current occurrence and graph.
    now = db_now(conn)
    if row["rev"] != args["occurrence"]["rev"] or not is_ready(conn, case, row, now):
        raise WorkflowError(409, "not-ready")
    body = row["body"]
    attempt_id = f"attempt/{uuid4()}"
    deadline = now + timedelta(seconds=args["duration_seconds"])
    snapshot = {
        "occurrence": {"id": row["id"], "rev": row["rev"]},
        "generation": case["generation"],
        "worker": principal,
        "plan": resolve_pin(conn, case, body["plan"], "plan"),
        "inputs": [resolve_pin(conn, case, ref, "input") for ref in body["inputs"]],
        "guidance": [
            resolve_pin(conn, case, ref, "guidance") for ref in body["guidance"]
        ],
        "acquired_at": now.isoformat(),
        "initial_deadline": deadline.isoformat(),
    }
    attempt = write_resource(conn, scope, attempt_id, "bpim/attempt", snapshot)
    token = secrets.token_urlsafe(32)
    conn.execute(
        """INSERT INTO bpim_scopes.lease VALUES (%s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (scope_id, occurrence_id) DO UPDATE SET
          generation = EXCLUDED.generation, worker = EXCLUDED.worker,
          attempt_id = EXCLUDED.attempt_id, token_hash = EXCLUDED.token_hash,
          deadline = EXCLUDED.deadline""",
        (
            scope,
            row["id"],
            case["generation"],
            principal,
            attempt_id,
            token_hash(token),
            deadline,
        ),
    )
    return {"attempt": attempt, "token": token, "deadline": deadline.isoformat()}


def live_lease(conn, case, principal, args):
    lease = active_lease(conn, case, args["occurrence_id"])
    now = db_now(conn)
    if (
        lease is None
        or lease["worker"] != principal
        or lease["attempt_id"] != args["attempt_id"]
        or lease["deadline"] <= now
        or not hmac.compare_digest(lease["token_hash"], token_hash(args["token"]))
    ):
        raise WorkflowError(409, "stale-acquisition")
    return lease


def heartbeat(conn, case, principal, args):
    lease = live_lease(conn, case, principal, args)
    deadline = lease["deadline"] + timedelta(seconds=args["duration_seconds"])
    conn.execute(
        "UPDATE bpim_scopes.lease SET deadline = %s WHERE scope_id = %s AND occurrence_id = %s",
        (deadline, case["scope_id"], args["occurrence_id"]),
    )
    return {"attempt_id": lease["attempt_id"], "deadline": deadline.isoformat()}


def release(conn, case, principal, args):
    lease = live_lease(conn, case, principal, args)
    conn.execute(
        "DELETE FROM bpim_scopes.lease WHERE scope_id = %s AND occurrence_id = %s",
        (case["scope_id"], args["occurrence_id"]),
    )
    return {"attempt_id": lease["attempt_id"], "released": True}


OWNER_OPERATIONS = {
    "grant-worker": grant_worker,
    "put-revision": put_revision,
    "create-occurrence": create_occurrence,
    "add-dependency": add_dependency,
}
WORKER_OPERATIONS = {"claim": claim, "heartbeat": heartbeat, "release": release}


class WorkflowStore:
    def __init__(self, store: Store, principals):
        self.store = store
        self.principals = principals

    def ready(self, principal, case_id):
        with self.store.connect() as conn:
            case, member = lock_case(conn, principal, case_id)
            if not member:
                raise WorkflowError(403, "worker-required")
            return {"case": descriptor(case), "ready": ready_on(conn, case)}

    def candidates(self, principal):
        candidates = []
        # Separate transactions avoid holding multiple case locks simultaneously.
        for case in self.store.list(principal):
            try:
                candidate = self.ready(principal, case["id"])
            except WorkflowError as exc:
                if exc.status not in (403, 404):
                    raise
                continue
            if candidate["ready"]:
                candidates.append(candidate)
        return candidates

    def workflow(self, principal, case_id, generation, operation, key, args):
        with self.store.connect() as conn:
            case, member = lock_case(conn, principal, case_id)
            if operation in OWNER_OPERATIONS:
                if case["owner"] != principal:
                    raise WorkflowError(403, "owner-required")
                execute = OWNER_OPERATIONS[operation]
            else:
                if not member:
                    raise WorkflowError(403, "worker-required")
                execute = WORKER_OPERATIONS[operation]
            if generation != case["generation"]:
                raise WorkflowError(409, "stale-generation")
            args = normalize_refs(case, operation, args)
            identity = (case_id, generation, principal, operation, key)
            previous = conn.execute(
                "SELECT result, arguments = %s AS matches FROM bpim_registry.workflow_request "
                "WHERE case_id = %s AND generation = %s AND principal = %s "
                "AND operation = %s AND request_id = %s",
                (Jsonb(args), *identity),
            ).fetchone()
            if previous is not None:
                if not previous["matches"]:
                    raise WorkflowError(409, "request-conflict")
                return previous["result"]
            if operation == "grant-worker" and args["worker"] not in self.principals:
                raise WorkflowError(400, "unknown-worker")
            result = execute(conn, case, principal, args)
            conn.execute(
                "INSERT INTO bpim_registry.workflow_request VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (*identity, Jsonb(args), Jsonb(result)),
            )
            if key == self.store.fail_request:
                raise WorkflowError(503, "temporarily-unavailable")
            return result
