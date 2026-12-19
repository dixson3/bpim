from uuid import uuid4

import psycopg
from psycopg.rows import DictRow, dict_row
from psycopg.types.json import Jsonb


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

            case_id, scope_id, rev = (str(uuid4()) for _ in range(3))
            address = f"{self.base_url}/scopes/{scope_id}/"
            conn.execute("INSERT INTO bpim_scopes.scope VALUES (%s)", (scope_id,))
            if request_id == self.fail_request:
                raise ProvisioningFailure
            conn.execute(
                "INSERT INTO bpim_scopes.resource VALUES (%s, %s, %s, %s, %s)",
                (scope_id, "casefile", rev, "bpim/casefile", Jsonb({"title": title})),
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
            "SELECT id, address, generation, state FROM bpim_registry.casefile "
            "WHERE owner = %s AND id = %s",
            (principal, case_id),
        ).fetchone()

    def open(self, principal, case_id):
        with self.connect() as conn:
            return self.open_on(conn, principal, case_id)

    def list(self, principal):
        with self.connect() as conn:
            return conn.execute(
                "SELECT id, address, generation, state FROM bpim_registry.casefile "
                "WHERE owner = %s ORDER BY id",
                (principal,),
            ).fetchall()

    def show(self, principal, scope_id, resource_id, revision):
        with self.connect() as conn:
            authorized = conn.execute(
                "SELECT scope_id FROM bpim_registry.casefile "
                "WHERE owner = %s AND scope_id = %s AND state = 'active' FOR SHARE",
                (principal, scope_id),
            ).fetchone()
            if authorized is None:
                return None
            return conn.execute(
                "SELECT id, rev, type, body FROM bpim_scopes.resource "
                "WHERE scope_id = %s AND id = %s AND (%s::text IS NULL OR rev = %s)",
                (scope_id, resource_id, revision, revision),
            ).fetchone()
