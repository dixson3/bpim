from pathlib import Path
from uuid import uuid4

import psycopg
from psycopg.errors import ObjectNotInPrerequisiteState
from psycopg.rows import DictRow, dict_row
from psycopg.types.json import Jsonb

from bpim.migrate import LATEST
from bpim.workflow import WorkflowError, gate_access, resource, write_resource


class RequestConflict(Exception):
    pass


class ProvisioningFailure(Exception):
    pass


class Store:
    def __init__(
        self, dsn, base_url, fail_request=None, archive_root=None, archive_key_file=None
    ):
        self.dsn = dsn
        self.base_url = base_url.rstrip("/")
        self.fail_request = fail_request
        self.archive_root = Path(archive_root) if archive_root else None
        self.archive_key_file = Path(archive_key_file) if archive_key_file else None

    def connect(self):
        return psycopg.Connection[DictRow].connect(self.dsn, row_factory=dict_row)

    def initialize(self):
        """Check schema compatibility without installing or backfilling anything."""
        with self.connect() as conn:
            version = conn.execute(
                "SELECT max(version) AS version FROM bpim_registry.migration"
            ).fetchone()
            if version is None or version["version"] != LATEST:
                raise RuntimeError("Run bpim-migrate before starting the service")
            authority = conn.execute("""
                SELECT current_user = 'bpim_app' AND NOT (rolsuper OR rolcreaterole OR
                    rolcreatedb OR rolreplication OR rolbypassrls) AND NOT
                    pg_has_role(current_user, 'bpim_migration', 'MEMBER') AS valid
                FROM pg_roles WHERE rolname = current_user
            """).fetchone()
            if authority is None or not authority["valid"]:
                raise RuntimeError("Service requires the restricted bpim_app role")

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
            try:
                conn.execute(
                    "SELECT bpim_registry.provision(%s, %s, %s, %s)",
                    (case_id, scope_id, address, principal),
                )
            except ObjectNotInPrerequisiteState as exc:
                raise WorkflowError(409, "replay-only") from exc
            if request_id == self.fail_request:
                raise ProvisioningFailure
            write_resource(
                conn, scope_id, "casefile", "bpim/casefile", {"title": title}
            )
            conn.execute(
                "INSERT INTO bpim_registry.create_request VALUES (%s, %s, %s, %s)",
                (principal, request_id, Jsonb(parameters), case_id),
            )
            return self.open_on(conn, principal, case_id)

    def open_on(self, conn, principal, case_id):
        return conn.execute(
            "SELECT c.id, c.address, c.generation, c.state FROM bpim_registry.casefile c "
            "WHERE c.id = %s AND (c.owner = %s OR (c.state <> 'retired' AND EXISTS ("
            "SELECT 1 FROM bpim_registry.worker w WHERE w.case_id = c.id AND w.principal = %s)))",
            (case_id, principal, principal),
        ).fetchone()

    def open(self, principal, case_id, human=False):
        with self.connect() as conn:
            result = self.open_on(conn, principal, case_id)
            if result is None and human:
                case = conn.execute(
                    "SELECT * FROM bpim_registry.casefile WHERE id = %s AND state <> 'retired'",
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
                "WHERE c.owner = %s OR (c.state <> 'retired' AND EXISTS ("
                "SELECT 1 FROM bpim_registry.worker w WHERE w.case_id = c.id AND w.principal = %s)) "
                "ORDER BY c.id",
                (principal, principal),
            ).fetchall()
            if human:
                known = {case["id"] for case in cases}
                others = conn.execute(
                    "SELECT * FROM bpim_registry.casefile WHERE state <> 'retired' ORDER BY id"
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
                "AND c.state <> 'retired'",
                (principal, principal, scope_id),
            ).fetchone()
            if case is None or not (
                case["member"] or (human and gate_access(conn, scope_id, principal))
            ):
                return None
            return resource(conn, scope_id, resource_id, revision)
