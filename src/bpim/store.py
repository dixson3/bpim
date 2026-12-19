from uuid import uuid4

import psycopg
from psycopg.rows import DictRow, dict_row
from psycopg.types.json import Jsonb

from bpim.workflow import gate_access, resource, write_resource


class RequestConflict(Exception):
    pass


class ProvisioningFailure(Exception):
    pass


class Store:
    def __init__(self, dsn, base_url, fail_request=None):
        self.dsn = dsn
        self.base_url = base_url.rstrip("/")
        self.fail_request = fail_request

    def connect(self):
        return psycopg.Connection[DictRow].connect(self.dsn, row_factory=dict_row)

    def initialize(self):
        with self.connect() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(88262431)")
            conn.execute("""
CREATE SCHEMA IF NOT EXISTS bpim_registry;
CREATE SCHEMA IF NOT EXISTS bpim_scopes;
CREATE TABLE IF NOT EXISTS bpim_scopes.scope (
    id text PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS bpim_scopes.resource (
    scope_id text NOT NULL REFERENCES bpim_scopes.scope(id),
    id text NOT NULL,
    rev text NOT NULL,
    type text NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (scope_id, id)
);
CREATE TABLE IF NOT EXISTS bpim_registry.casefile (
    id text PRIMARY KEY,
    scope_id text NOT NULL UNIQUE REFERENCES bpim_scopes.scope(id),
    address text NOT NULL UNIQUE,
    owner text NOT NULL,
    generation integer NOT NULL CHECK (generation > 0),
    state text NOT NULL CHECK (state = 'active'),
    UNIQUE (owner, id)
);
CREATE TABLE IF NOT EXISTS bpim_registry.create_request (
    principal text NOT NULL,
    request_id text NOT NULL,
    parameters jsonb NOT NULL,
    case_id text NOT NULL UNIQUE,
    PRIMARY KEY (principal, request_id),
    FOREIGN KEY (principal, case_id) REFERENCES bpim_registry.casefile(owner, id)
);
CREATE TABLE IF NOT EXISTS bpim_scopes.resource_revision (
    scope_id text NOT NULL,
    id text NOT NULL,
    rev text NOT NULL,
    type text NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (scope_id, id, rev),
    FOREIGN KEY (scope_id, id) REFERENCES bpim_scopes.resource(scope_id, id)
);
INSERT INTO bpim_scopes.resource_revision (scope_id, id, rev, type, body)
SELECT scope_id, id, rev, type, body FROM bpim_scopes.resource
ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS bpim_registry.worker (
    case_id text NOT NULL REFERENCES bpim_registry.casefile(id),
    principal text NOT NULL,
    PRIMARY KEY (case_id, principal)
);
CREATE TABLE IF NOT EXISTS bpim_scopes.lease (
    scope_id text NOT NULL,
    occurrence_id text NOT NULL,
    generation integer NOT NULL,
    worker text NOT NULL,
    attempt_id text NOT NULL,
    token_hash text NOT NULL,
    deadline timestamptz NOT NULL,
    PRIMARY KEY (scope_id, occurrence_id),
    FOREIGN KEY (scope_id, occurrence_id) REFERENCES bpim_scopes.resource(scope_id, id),
    FOREIGN KEY (scope_id, attempt_id) REFERENCES bpim_scopes.resource(scope_id, id)
);
CREATE TABLE IF NOT EXISTS bpim_scopes.completion (
    scope_id text NOT NULL,
    generation integer NOT NULL,
    attempt_id text NOT NULL,
    occurrence_id text NOT NULL,
    worker text NOT NULL,
    token_hash text NOT NULL,
    submission jsonb NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (scope_id, generation, attempt_id),
    FOREIGN KEY (scope_id, attempt_id) REFERENCES bpim_scopes.resource(scope_id, id),
    FOREIGN KEY (scope_id, occurrence_id) REFERENCES bpim_scopes.resource(scope_id, id)
);
CREATE TABLE IF NOT EXISTS bpim_registry.workflow_request (
    case_id text NOT NULL REFERENCES bpim_registry.casefile(id),
    generation integer NOT NULL,
    principal text NOT NULL,
    operation text NOT NULL,
    request_id text NOT NULL,
    arguments jsonb NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (case_id, generation, principal, operation, request_id)
);
""")

    def create(self, principal, request_id, title):
        parameters = {"title": title}
        with self.connect() as conn:
            # Serialize competing first writes for this principal/key. Hash collisions
            # only serialize unrelated requests; the exact key is checked below.
            conn.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))",
                (principal, request_id),
            )
            previous = conn.execute(
                "SELECT parameters, case_id FROM bpim_registry.create_request "
                "WHERE principal = %s AND request_id = %s",
                (principal, request_id),
            ).fetchone()
            if previous:
                if previous["parameters"] != parameters:
                    raise RequestConflict
                return self.open_on(conn, principal, previous["case_id"])

            case_id, scope_id = (str(uuid4()) for _ in range(2))
            address = f"{self.base_url}/scopes/{scope_id}/"
            conn.execute("INSERT INTO bpim_scopes.scope VALUES (%s)", (scope_id,))
            if request_id == self.fail_request:
                raise ProvisioningFailure
            write_resource(
                conn, scope_id, "casefile", "bpim/casefile", {"title": title}
            )
            conn.execute(
                "INSERT INTO bpim_registry.casefile VALUES (%s, %s, %s, %s, 1, 'active')",
                (case_id, scope_id, address, principal),
            )
            conn.execute(
                "INSERT INTO bpim_registry.create_request VALUES (%s, %s, %s, %s)",
                (principal, request_id, Jsonb(parameters), case_id),
            )
            return self.open_on(conn, principal, case_id)

    def open_on(self, conn, principal, case_id):
        return conn.execute(
            "SELECT c.id, c.address, c.generation, c.state FROM bpim_registry.casefile c "
            "WHERE c.id = %s AND c.state = 'active' AND (c.owner = %s OR EXISTS ("
            "SELECT 1 FROM bpim_registry.worker w WHERE w.case_id = c.id AND w.principal = %s))",
            (case_id, principal, principal),
        ).fetchone()

    def open(self, principal, case_id, human=False):
        with self.connect() as conn:
            result = self.open_on(conn, principal, case_id)
            if result is None and human:
                case = conn.execute(
                    "SELECT * FROM bpim_registry.casefile WHERE id = %s AND state = 'active' FOR SHARE",
                    (case_id,),
                ).fetchone()
                if case and gate_access(conn, case["scope_id"], principal):
                    return {
                        key: case[key]
                        for key in ("id", "address", "generation", "state")
                    }
            return result

    def list(self, principal, human=False):
        with self.connect() as conn:
            cases = conn.execute(
                "SELECT c.id, c.address, c.generation, c.state FROM bpim_registry.casefile c "
                "WHERE c.state = 'active' AND (c.owner = %s OR EXISTS ("
                "SELECT 1 FROM bpim_registry.worker w WHERE w.case_id = c.id AND w.principal = %s)) "
                "ORDER BY c.id",
                (principal, principal),
            ).fetchall()
            if human:
                known = {case["id"] for case in cases}
                others = conn.execute(
                    "SELECT * FROM bpim_registry.casefile WHERE state = 'active' ORDER BY id"
                ).fetchall()
                cases.extend(
                    {key: case[key] for key in ("id", "address", "generation", "state")}
                    for case in others
                    if case["id"] not in known
                    and gate_access(conn, case["scope_id"], principal)
                )
                cases.sort(key=lambda case: case["id"])
            return cases

    def show(self, principal, scope_id, resource_id, revision, human=False):
        with self.connect() as conn:
            case = conn.execute(
                "SELECT c.*, (c.owner = %s OR EXISTS ("
                "SELECT 1 FROM bpim_registry.worker w WHERE w.case_id = c.id AND w.principal = %s)) "
                "AS member FROM bpim_registry.casefile c WHERE c.scope_id = %s "
                "AND c.state = 'active' FOR SHARE OF c",
                (principal, principal, scope_id),
            ).fetchone()
            if case is None or not (
                case["member"] or (human and gate_access(conn, scope_id, principal))
            ):
                return None
            return resource(conn, scope_id, resource_id, revision)
