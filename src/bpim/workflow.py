"""Casefile workflow operations. All mutable decisions use the registry row lock."""

import hashlib
import hmac
import secrets
from datetime import timedelta
from typing import TYPE_CHECKING
from uuid import uuid4

from psycopg.types.json import Jsonb

from bpim.definitions import PROFILE, validate_definition
from bpim.instances import COMPILER, bind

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
    result = conn.execute(
        "SELECT bpim_scopes.append_resource(scope_id, generation, %s, %s, %s, %s) "
        "FROM bpim_registry.casefile WHERE scope_id = %s",
        (resource_id, rev, resource_type, Jsonb(body), scope),
    ).fetchone()
    if result is None:
        raise WorkflowError(404, "resource-not-found")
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


POLICY_ID = "workflow/policy"
ACTIVE_ID = "workflow/active-plan"


def gate_access(conn, scope, principal):
    # Pending and historical proposals retain the gate that authorized their decision.
    policy = resource(conn, scope, POLICY_ID)
    if policy is not None and any(
        principal in gate["approvers"] for gate in policy["body"]["gates"].values()
    ):
        return True
    return (
        conn.execute(
            "SELECT 1 FROM bpim_scopes.resource WHERE scope_id = %s "
            "AND type = 'bpim/proposal' AND (body->'gate'->'approvers') ? %s LIMIT 1",
            (scope, principal),
        ).fetchone()
        is not None
    )


def lock_case(conn, principal, case_id, human=False):
    # Lock first, then evaluate authorization and generation using fresh statements.
    # Every supported case mutation takes this lock.
    case = conn.execute(
        "SELECT * FROM bpim_registry.lock_case(%s)",
        (case_id,),
    ).fetchone()
    if case is None or case["state"] == "retired":
        raise WorkflowError(404, "resource-not-found")
    member = (
        conn.execute(
            "SELECT 1 FROM bpim_registry.worker WHERE case_id = %s AND principal = %s",
            (case_id, principal),
        ).fetchone()
        is not None
    )
    if (
        case["owner"] != principal
        and not member
        and not (human and gate_access(conn, case["scope_id"], principal))
    ):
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


def normalize_refs(case, operation, args, source_address=None):
    """Canonicalize explicitly local pins before comparing a keyed request."""
    if operation == "invoke-definition":
        refs = [args["definition"], args["plan"]]
    elif operation == "claim":
        refs = [args["occurrence"]]
    elif operation == "create-occurrence":
        refs = [args["plan"], *args["inputs"], *args["guidance"]]
    elif operation == "configure-policy":
        refs = [args["legacy_base"]] if args["legacy_base"] is not None else []
    elif operation == "propose-plan":
        refs = [args["base"], args["plan"]]
    elif operation == "decide-plan":
        refs = [args["base"], args["proposal"]]
    elif operation == "complete":
        submission = args["submission"]
        refs = list(submission["refs"])
        if submission["amendment"] is not None:
            refs.append(submission["amendment"]["plan"])
    elif (
        operation == "put-revision"
        and source_address is not None
        and args["kind"] == "plan"
        and "formula_pins" in args["body"]
    ):
        refs = args["body"]["formula_pins"]
        if not isinstance(refs, list) or any(
            not isinstance(ref, dict)
            or set(ref) not in ({"id", "rev"}, {"id", "rev", "scope"})
            or not all(isinstance(value, str) for value in ref.values())
            for ref in refs
        ):
            raise WorkflowError(400, "invalid-formula-pins")
    else:
        return args
    for ref in refs:
        if ref.get("scope") not in (None, case["address"], source_address):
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


def row_pin(row):
    return {"id": row["id"], "rev": row["rev"]}


def active_plan(conn, scope):
    return resource(conn, scope, ACTIVE_ID)


def check_active(conn, scope, plan):
    active = active_plan(conn, scope)
    if active is not None and active["body"]["plan"] != plan:
        raise WorkflowError(409, "plan-not-active")


def is_ready(conn, case, row, now):
    if row["body"]["state"] != "open" or blockers(conn, case["scope_id"], row["id"]):
        return False
    active = active_plan(conn, case["scope_id"])
    if active is not None and active["body"]["plan"] != row["body"]["plan"]:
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
    if args["kind"] == "plan" and "formula_pins" in args["body"]:
        refs = args["body"]["formula_pins"]
        if not isinstance(refs, list):
            raise WorkflowError(400, "invalid-formula-pins")
        normalized = []
        for ref in refs:
            if (
                not isinstance(ref, dict)
                or set(ref) not in ({"id", "rev"}, {"id", "rev", "scope"})
                or not all(isinstance(value, str) for value in ref.values())
            ):
                raise WorkflowError(400, "invalid-formula-pins")
            normalized.append(resolve_pin(conn, case, ref, "workflow-definition"))
        if len({(ref["id"], ref["rev"]) for ref in normalized}) != len(normalized):
            raise WorkflowError(400, "invalid-formula-pins")
        body = {**args["body"], "formula_pins": normalized}
    else:
        body = args["body"]
    resource_type = f"bpim/{args['kind']}"
    if current is not None and current["type"] != resource_type:
        raise WorkflowError(409, "resource-conflict")
    return write_resource(conn, scope, args["id"], resource_type, body)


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
    check_active(conn, scope, body["plan"])
    return write_resource(conn, scope, args["id"], "bpim/occurrence", body)


def add_dependency(conn, case, principal, args):
    scope = case["scope_id"]
    dependent, prerequisite = args["dependent"], args["prerequisite"]
    row = occurrence(conn, scope, dependent)
    other = occurrence(conn, scope, prerequisite)
    if "dispatch" in row["body"] or "dispatch" in other["body"]:
        raise WorkflowError(409, "generated-topology-sealed")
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
    if "dispatch" in body:
        snapshot["dispatch"] = body["dispatch"]
    active = active_plan(conn, scope)
    if active is not None:
        snapshot["active"] = row_pin(active)
    if "proposal" in body:
        snapshot["proposal"] = body["proposal"]
        snapshot["evidence"] = body["evidence"]
        snapshot["role"] = body["role"]
    if "fix" in body:
        fix = occurrence(conn, scope, body["fix"])
        fix_outcome = fix["body"]["outcome"]
        outcome = resource(conn, scope, fix_outcome["id"], fix_outcome["rev"])
        snapshot["fix_outcome"] = fix_outcome
        snapshot["expected_commit"] = outcome["body"]["commit"]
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


def configure_policy(conn, case, principal, args):
    scope = case["scope_id"]
    active = active_plan(conn, scope)
    legacy = args["legacy_base"]
    if active is None:
        if legacy is not None:
            legacy = resolve_pin(conn, case, legacy, "plan")
            # Only adopt a revision already enabled through legacy occurrence setup.
            prior = conn.execute(
                "SELECT 1 FROM bpim_scopes.resource WHERE scope_id = %s "
                "AND type = 'bpim/occurrence' AND body->'plan' = %s LIMIT 1",
                (scope, Jsonb(legacy)),
            ).fetchone()
            if prior is None:
                raise WorkflowError(409, "invalid-legacy-base")
        active_ref = write_resource(
            conn,
            scope,
            ACTIVE_ID,
            "bpim/active-plan",
            {
                "plan": legacy,
                "proposal": None,
                "decision": None,
            },
        )
    else:
        if legacy is not None:
            raise WorkflowError(409, "invalid-legacy-base")
        active_ref = row_pin(active)
        pending = conn.execute(
            "SELECT 1 FROM bpim_scopes.resource WHERE scope_id = %s "
            "AND type = 'bpim/proposal' AND body->>'state' = 'pending' "
            "AND body->'base' = %s AND body->'generation' = %s LIMIT 1",
            (scope, Jsonb(active_ref), Jsonb(case["generation"])),
        ).fetchone()
        if pending:
            raise WorkflowError(409, "pending-proposal")
    policy = write_resource(
        conn,
        scope,
        POLICY_ID,
        "bpim/policy",
        {
            "gates": args["gates"],
            "plan_gate": args["plan_gate"],
        },
    )
    return {"policy": policy, "active": active_ref}


def require_base(conn, case, base):
    active = active_plan(conn, case["scope_id"])
    if active is None or row_pin(active) != base:
        raise WorkflowError(409, "stale-base")
    return active


def decide(conn, case, principal, proposal, decision):
    scope = case["scope_id"]
    body = proposal["body"]
    base = body["base"]
    require_base(conn, case, base)
    if body["state"] != "pending":
        raise WorkflowError(409, "proposal-closed")
    decision_ref = write_resource(
        conn,
        scope,
        f"decision/{uuid4()}",
        "bpim/decision",
        {
            "proposal": row_pin(proposal),
            "base": base,
            "plan": body["plan"],
            "gate": body["gate"],
            "generation": case["generation"],
            "principal": principal,
            "decision": decision,
        },
    )
    active_ref = base
    if decision == "approve":
        active_ref = write_resource(
            conn,
            scope,
            ACTIVE_ID,
            "bpim/active-plan",
            {
                "plan": body["plan"],
                "proposal": row_pin(proposal),
                "decision": decision_ref,
            },
        )
    for ref in body["obligations"]:
        row = occurrence(conn, scope, ref["id"])
        if row_pin(row) != ref or row["body"]["state"] != "pending":
            raise WorkflowError(409, "obligation-conflict")
        row["body"]["state"] = "open" if decision == "approve" else "rejected"
        row["body"]["decision"] = decision_ref
        row["body"]["proposal"] = row_pin(proposal)
        write_resource(conn, scope, row["id"], "bpim/occurrence", row["body"])
    body["state"] = "approved" if decision == "approve" else "rejected"
    body["decision"] = decision_ref
    proposal_ref = write_resource(conn, scope, proposal["id"], "bpim/proposal", body)
    return {"proposal": proposal_ref, "active": active_ref, "decision": decision_ref}


def create_proposal(
    conn, case, principal, base, plan, amendment=None, evidence=None, attempt=None
):
    scope = case["scope_id"]
    active = require_base(conn, case, base)
    plan = resolve_pin(conn, case, plan, "plan")
    if active["body"]["plan"] == plan:
        raise WorkflowError(409, "plan-already-active")
    duplicate = conn.execute(
        "SELECT 1 FROM bpim_scopes.resource WHERE scope_id = %s "
        "AND type = 'bpim/proposal' AND body->'base' = %s AND body->'plan' = %s "
        "AND body->'generation' = %s LIMIT 1",
        (scope, Jsonb(base), Jsonb(plan), Jsonb(case["generation"])),
    ).fetchone()
    if duplicate:
        raise WorkflowError(409, "duplicate-proposal")
    policy = resource(conn, scope, POLICY_ID)
    gate_name = policy["body"]["plan_gate"]
    gate = {"name": gate_name, **policy["body"]["gates"][gate_name]}
    proposal_id = f"proposal/{uuid4()}"
    obligations = []
    if amendment is not None:
        fix, retest = amendment["fix"], amendment["retest"]
        if fix == retest or any(resource(conn, scope, item) for item in (fix, retest)):
            raise WorkflowError(409, "resource-conflict")
        common = {
            "state": "pending",
            "plan": plan,
            "inputs": [],
            "guidance": [],
            "proposal_id": proposal_id,
            "evidence": evidence,
        }
        obligations.append(
            write_resource(
                conn,
                scope,
                fix,
                "bpim/occurrence",
                {
                    **common,
                    "dependencies": [],
                    "role": "fix",
                },
            )
        )
        edge = write_resource(
            conn,
            scope,
            f"dependency/{uuid4()}",
            "bpim/dependency",
            {
                "dependent": retest,
                "prerequisite": fix,
            },
        )
        obligations.append(
            write_resource(
                conn,
                scope,
                retest,
                "bpim/occurrence",
                {
                    **common,
                    "dependencies": [edge],
                    "role": "retest",
                    "fix": fix,
                },
            )
        )
    proposal_ref = write_resource(
        conn,
        scope,
        proposal_id,
        "bpim/proposal",
        {
            "state": "pending",
            "generation": case["generation"],
            "base": base,
            "plan": plan,
            "policy": row_pin(policy),
            "gate": gate,
            "obligations": obligations,
            "evidence": evidence,
            "attempt": attempt,
        },
    )
    if not gate["required"]:
        return decide(
            conn, case, principal, resource(conn, scope, proposal_id), "approve"
        )
    return {"proposal": proposal_ref, "active": base, "decision": None}


def propose_plan(conn, case, principal, args):
    return create_proposal(conn, case, principal, args["base"], args["plan"])


def decision_authority(conn, case, principal, args, humans, member):
    # Check the immutable gate before any keyed receipt lookup, even on replay.
    proposal_ref = resolve_pin(conn, case, args["proposal"], "proposal")
    proposal = resource(conn, case["scope_id"], proposal_ref["id"], proposal_ref["rev"])
    if proposal["body"]["generation"] != case["generation"]:
        raise WorkflowError(409, "stale-generation")
    gate = proposal["body"]["gate"]
    if (
        principal not in humans
        or member
        or not gate["required"]
        or principal not in gate["approvers"]
    ):
        raise WorkflowError(403, "approver-required")


def decide_plan(conn, case, principal, args):
    require_base(conn, case, args["base"])
    proposal = resource(conn, case["scope_id"], args["proposal"]["id"])
    if (
        row_pin(proposal) != args["proposal"]
        or proposal["body"]["base"] != args["base"]
    ):
        raise WorkflowError(409, "stale-proposal")
    return decide(conn, case, principal, proposal, args["decision"])


def complete(conn, case, principal, args):
    scope = case["scope_id"]
    submission = args["submission"]
    proof = token_hash(args["token"])
    accepted = conn.execute(
        "SELECT *, submission = %s AS matches FROM bpim_scopes.completion "
        "WHERE scope_id = %s AND generation = %s AND attempt_id = %s",
        (Jsonb(submission), scope, case["generation"], args["attempt_id"]),
    ).fetchone()
    if accepted is not None:
        if (
            accepted["worker"] != principal
            or accepted["occurrence_id"] != args["occurrence_id"]
            or not hmac.compare_digest(accepted["token_hash"], proof)
        ):
            raise WorkflowError(409, "stale-acquisition")
        if not accepted["matches"]:
            raise WorkflowError(409, "submission-conflict")
        return accepted["result"]
    lease = live_lease(conn, case, principal, args)
    row = occurrence(conn, scope, args["occurrence_id"])
    if row["body"]["state"] != "open" or blockers(conn, scope, row["id"]):
        raise WorkflowError(409, "not-ready")
    attempt = resource(conn, scope, lease["attempt_id"])
    attempt_ref = row_pin(attempt)
    expected = attempt["body"].get("expected_commit")
    if (
        submission["verdict"] == "passed"
        and expected is not None
        and submission["commit"] != expected
    ):
        raise WorkflowError(409, "commit-mismatch")
    for ref in submission["refs"]:
        target = resource(conn, scope, ref["id"], ref["rev"])
        if target is None or target["type"] not in (
            "bpim/input",
            "bpim/guidance",
            "bpim/evidence",
        ):
            raise WorkflowError(404, "resource-not-found")
    evidence = write_resource(
        conn,
        scope,
        f"evidence/{uuid4()}",
        "bpim/evidence",
        {
            "attempt": attempt_ref,
            "commit": submission["commit"],
            "verdict": submission["verdict"],
            "data": submission["evidence"],
            "refs": submission["refs"],
        },
    )
    active = active_plan(conn, scope)
    transition = {
        "proposal": None,
        "active": row_pin(active) if active else None,
        "decision": None,
    }
    amendment = submission["amendment"]
    if amendment is not None:
        if active is None or attempt["body"].get("active") != row_pin(active):
            raise WorkflowError(409, "stale-base")
        transition = create_proposal(
            conn,
            case,
            principal,
            row_pin(active),
            amendment["plan"],
            amendment,
            evidence,
            attempt_ref,
        )
    outcome = write_resource(
        conn,
        scope,
        f"outcome/{uuid4()}",
        "bpim/outcome",
        {
            "attempt": attempt_ref,
            "commit": submission["commit"],
            "verdict": submission["verdict"],
            "evidence": evidence,
            "proposal": transition["proposal"],
            **(
                {"dispatch": row["body"]["dispatch"]}
                if "dispatch" in row["body"]
                else {}
            ),
        },
    )
    body = row["body"]
    body["state"] = "completed" if submission["verdict"] == "passed" else "failed"
    body["outcome"] = outcome
    occurrence_ref = write_resource(conn, scope, row["id"], "bpim/occurrence", body)
    if "dispatch" in body and body["dispatch"].get("run"):
        run = resource(conn, scope, body["dispatch"]["run"])
        run_body = run["body"]
        step = run_body["steps"][body["dispatch"]["step"]]
        step.update(state=body["state"], occurrence=occurrence_ref, outcome=outcome)
        write_resource(conn, scope, run["id"], "bpim/process-run", run_body)
    conn.execute(
        "DELETE FROM bpim_scopes.lease WHERE scope_id = %s AND occurrence_id = %s",
        (scope, row["id"]),
    )
    result = {
        "outcome": outcome,
        "occurrence": occurrence_ref,
        "evidence": evidence,
        **transition,
    }
    conn.execute(
        "INSERT INTO bpim_scopes.completion VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
        (
            scope,
            case["generation"],
            attempt["id"],
            row["id"],
            principal,
            proof,
            Jsonb(submission),
            Jsonb(result),
        ),
    )
    return result


def publish_definition(conn, case, principal, args):
    body = validate_definition(args)
    scope = case["scope_id"]
    resource_id = f"definition/{args['name']}"
    previous = conn.execute(
        "SELECT id, rev FROM bpim_scopes.resource_revision "
        "WHERE scope_id = %s AND id = %s AND type = 'bpim/workflow-definition' "
        "AND body @> %s LIMIT 1",
        (
            scope,
            resource_id,
            Jsonb(
                {
                    field: body[field]
                    for field in ("profile", "source_id", "format", "source", "digest")
                }
            ),
        ),
    ).fetchone()
    if previous is not None:
        return row_pin(previous)
    return write_resource(conn, scope, resource_id, "bpim/workflow-definition", body)


def invoke_definition(conn, case, principal, args):
    scope = case["scope_id"]
    definition = resolve_pin(conn, case, args["definition"], "workflow-definition")
    plan = resolve_pin(conn, case, args["plan"], "plan")
    check_active(conn, scope, plan)
    if active_plan(conn, scope) is not None:
        approved = resource(conn, scope, plan["id"], plan["rev"])
        authorized = approved["body"].get("formula_pins", [])
        if not isinstance(authorized, list) or definition not in authorized:
            raise WorkflowError(409, "formula-not-authorized")
    edition = resource(conn, scope, definition["id"], definition["rev"])["body"]
    if edition["profile"] != PROFILE:
        raise WorkflowError(400, "unsupported-profile")
    graph = edition["graph"]
    bound = bind(graph, edition["format"], args["bindings"])
    invocation_id = f"invocation-{uuid4()}"
    template = None
    run_id = None
    if args["target"] == "process":
        template_id = f"template/{token_hash(definition['id'] + ':' + definition['rev'] + ':' + COMPILER)}"
        existing = resource(conn, scope, template_id)
        template = (
            row_pin(existing)
            if existing
            else write_resource(
                conn,
                scope,
                template_id,
                "bpim/process-definition",
                {"compiler": COMPILER, "definition": definition, "graph": graph},
            )
        )
        run_id = f"run-{uuid4()}"
    mapping = {step["id"]: f"work-{uuid4()}" for step in bound["steps"]}
    dependencies = {name: [] for name in mapping}
    for edge in graph["edges"]:
        edge_ref = write_resource(
            conn,
            scope,
            f"dependency/{uuid4()}",
            "bpim/dependency",
            {
                "dependent": mapping[edge["to"]],
                "prerequisite": mapping[edge["from"]],
                "source": edge,
                "invocation": invocation_id,
            },
        )
        dependencies[edge["to"]].append(edge_ref)
    dispatch = {
        "invocation": invocation_id,
        "definition": definition,
        "target": args["target"],
        "run": run_id,
        "template": template,
    }
    steps = {}
    for step in bound["steps"]:
        name = step["id"]
        linkage = {**dispatch, "step": name}
        input_ref = write_resource(
            conn,
            scope,
            f"bound/{uuid4()}",
            "bpim/input",
            {
                "dispatch": linkage,
                "step": step,
                "provenance": graph["provenance"]
                .get("nodes", {})
                .get(name, {"locator": step["locator"]}),
            },
        )
        work = write_resource(
            conn,
            scope,
            mapping[name],
            "bpim/occurrence",
            {
                "state": "open",
                "plan": plan,
                "inputs": [input_ref],
                "guidance": [],
                "dependencies": dependencies[name],
                "dispatch": linkage,
                "bound_input": input_ref,
            },
        )
        steps[name] = {"occurrence": work, "input": input_ref, "state": "open"}
    run = None
    if run_id:
        run = write_resource(
            conn,
            scope,
            run_id,
            "bpim/process-run",
            {
                "template": template,
                "invocation": invocation_id,
                "plan": plan,
                "steps": steps,
                "bindings": bound["resolved"],
            },
        )
    invocation = write_resource(
        conn,
        scope,
        invocation_id,
        "bpim/invocation",
        {
            **dispatch,
            "run": run,
            "plan": plan,
            "steps": steps,
            "source": {key: edition[key] for key in ("source_id", "format", "digest")},
            "provenance": graph["provenance"],
            "bindings": {
                key: bound[key] for key in ("supplied", "resolved", "defaulted")
            },
            "description": bound["description"],
        },
    )
    return {
        "invocation": invocation,
        "target": args["target"],
        "template": template,
        "run": run,
        "steps": steps,
    }


OWNER_OPERATIONS = {
    "invoke-definition": invoke_definition,
    "publish-definition": publish_definition,
    "grant-worker": grant_worker,
    "put-revision": put_revision,
    "create-occurrence": create_occurrence,
    "add-dependency": add_dependency,
    "configure-policy": configure_policy,
    "propose-plan": propose_plan,
}
WORKER_OPERATIONS = {
    "claim": claim,
    "heartbeat": heartbeat,
    "release": release,
    "complete": complete,
}
DECISION_OPERATIONS = {"decide-plan": decide_plan}


class WorkflowStore:
    def __init__(self, store: Store, principals, humans=()):
        self.store = store
        self.principals = principals
        self.humans = humans

    def ready(self, principal, case_id):
        with self.store.connect() as conn:
            case, member = lock_case(conn, principal, case_id, principal in self.humans)
            if not member:
                raise WorkflowError(403, "worker-required")
            if case["state"] != "active":
                return {"case": descriptor(case), "ready": []}
            return {"case": descriptor(case), "ready": ready_on(conn, case)}

    def candidates(self, principal):
        candidates = []
        with self.store.connect() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cases = conn.execute(
                "SELECT c.* FROM bpim_registry.casefile c JOIN bpim_registry.worker w "
                "ON w.case_id = c.id WHERE w.principal = %s AND c.state = 'active' ORDER BY c.id",
                (principal,),
            ).fetchall()
            for case in cases:
                ready = ready_on(conn, case)
                if ready:
                    candidates.append({"case": descriptor(case), "ready": ready})
        return candidates

    def validate_definition(self, principal, case_id, generation, args):
        with self.store.connect() as conn:
            case, _ = lock_case(conn, principal, case_id, principal in self.humans)
            if case["owner"] != principal:
                raise WorkflowError(403, "owner-required")
            if generation != case["generation"]:
                raise WorkflowError(409, "stale-generation")
            return validate_definition(args)

    def lifecycle(self, conn, case, principal, generation, operation, key, args):
        from bpim.archive_contract import admitted_bounds

        if case["owner"] != principal:
            raise WorkflowError(403, "owner-required")
        if generation != case["generation"]:
            raise WorkflowError(409, "stale-generation")
        identity = (case["id"], generation, principal, operation, key)
        previous = conn.execute(
            "SELECT result, arguments = %s AS matches FROM bpim_registry.lifecycle_request "
            "WHERE case_id = %s AND generation = %s AND principal = %s AND operation = %s AND request_id = %s",
            (Jsonb(args), *identity),
        ).fetchone()
        if previous is not None:
            if not previous["matches"]:
                raise WorkflowError(409, "request-conflict")
            return previous["result"]
        expected = "active" if operation == "close" else "closed"
        if case["state"] != expected:
            raise WorkflowError(409, "invalid-case-state")
        if args["scope_id"] != case["scope_id"]:
            raise WorkflowError(404, "resource-not-found")
        if operation == "seal":
            from bpim.archive_storage import ArchiveStorage, source_blobs

            admitted_bounds(conn, case)
            if conn.execute(
                "SELECT 1 FROM bpim_scopes.blob WHERE scope_id = %s LIMIT 1",
                (case["scope_id"],),
            ).fetchone():
                source_blobs(conn, case, ArchiveStorage(self.store.archive_root))
        transition = conn.execute(
            "SELECT bpim_registry.transition(%s, %s, %s, %s, %s, %s) AS result",
            (*identity, Jsonb(args)),
        ).fetchone()
        if transition is None:
            raise RuntimeError("Lifecycle transition returned no receipt")
        result = transition["result"]
        if key == self.store.fail_request:
            raise WorkflowError(503, "temporarily-unavailable")
        return result

    def replay_provenance(self, conn, case):
        from bpim.restore import authority_configuration

        provenance = conn.execute(
            "SELECT * FROM bpim_registry.restored_from WHERE case_id = %s",
            (case["id"],),
        ).fetchone()
        if provenance is None:
            raise WorkflowError(409, "restore-identity-conflict")
        authority_configuration(provenance["authorities"], self.principals, self.humans)
        return provenance

    def replay(self, conn, case, principal, member, generation, operation, key, args):
        provenance = self.replay_provenance(conn, case)
        source_address = provenance["source_address"]
        args = normalize_refs(case, operation, args, source_address)
        if operation in DECISION_OPERATIONS:
            decision_authority(conn, case, principal, args, self.humans, member)
        previous = conn.execute(
            "SELECT arguments, result FROM bpim_registry.workflow_request "
            "WHERE case_id = %s AND generation = %s AND principal = %s AND operation = %s AND request_id = %s",
            (case["id"], generation, principal, operation, key),
        ).fetchone()
        if previous is None:
            raise WorkflowError(409, "replay-only")
        recorded = normalize_refs(
            case, operation, previous["arguments"], source_address
        )
        matches = conn.execute(
            "SELECT %s::jsonb = %s::jsonb AS matches", (Jsonb(args), Jsonb(recorded))
        ).fetchone()
        if matches is None or not matches["matches"]:
            raise WorkflowError(409, "request-conflict")
        return previous["result"]

    def activate(self, conn, case, principal, generation, key, args):
        if case["owner"] != principal:
            raise WorkflowError(403, "owner-required")
        provenance = self.replay_provenance(conn, case)
        previous = conn.execute(
            "SELECT result, request_id, generation, arguments = %s AS matches FROM bpim_registry.activation_request WHERE case_id = %s",
            (Jsonb(args), case["id"]),
        ).fetchone()
        if (
            previous is not None
            and previous["request_id"] == key
            and previous["generation"] == generation
        ):
            if not previous["matches"]:
                raise WorkflowError(409, "request-conflict")
            return previous["result"]
        if case["generation"] != generation:
            raise WorkflowError(409, "stale-generation")
        if case["state"] != "replay-only" or generation >= 2**31 - 1:
            raise WorkflowError(409, "invalid-case-state")
        if (
            args["scope_id"] != case["scope_id"]
            or args["private_digest"] != provenance["private_digest"]
        ):
            raise WorkflowError(409, "restore-identity-conflict")
        row = conn.execute(
            "SELECT bpim_registry.activate_restored(%s,%s,%s,%s,%s) AS result",
            (case["id"], generation, principal, key, Jsonb(args)),
        ).fetchone()
        if row is None:
            raise WorkflowError(409, "restore-identity-conflict")
        if key == self.store.fail_request:
            raise WorkflowError(503, "temporarily-unavailable")
        return row["result"]

    def workflow(self, principal, case_id, generation, operation, key, args):
        with self.store.connect() as conn:
            case, member = lock_case(conn, principal, case_id, principal in self.humans)
            if operation == "activate":
                return self.activate(conn, case, principal, generation, key, args)
            if operation in ("close", "seal"):
                if case["state"] == "replay-only":
                    self.replay_provenance(conn, case)
                return self.lifecycle(
                    conn, case, principal, generation, operation, key, args
                )
            from functools import partial

            from bpim.archive_contract import register_blob, tombstone

            extra = {
                "register-blob": partial(
                    register_blob, storage_root=self.store.archive_root
                ),
                "tombstone": tombstone,
            }
            if operation in OWNER_OPERATIONS or operation in extra:
                if case["owner"] != principal:
                    raise WorkflowError(403, "owner-required")
                execute = extra.get(operation) or OWNER_OPERATIONS[operation]
            elif operation in DECISION_OPERATIONS:
                execute = DECISION_OPERATIONS[operation]
            else:
                if not member:
                    raise WorkflowError(403, "worker-required")
                execute = WORKER_OPERATIONS[operation]
            if generation != case["generation"]:
                raise WorkflowError(409, "stale-generation")
            if case["state"] == "replay-only":
                return self.replay(
                    conn, case, principal, member, generation, operation, key, args
                )
            if case["state"] == "sealed" or (
                case["state"] == "closed"
                and (
                    operation not in ("complete", "register-blob")
                    or (
                        operation == "complete"
                        and args["submission"]["amendment"] is not None
                    )
                )
            ):
                raise WorkflowError(409, "case-immutable")
            args = normalize_refs(case, operation, args)
            if operation in DECISION_OPERATIONS:
                decision_authority(conn, case, principal, args, self.humans, member)
            if operation == "configure-policy" and any(
                approver not in self.humans
                for gate in args["gates"].values()
                for approver in gate["approvers"]
            ):
                raise WorkflowError(400, "unknown-approver")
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
