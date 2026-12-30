"""Shared fixtures for the remaining Python tests. Native registry tests live in provider.rs."""

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from psycopg.rows import DictRow, dict_row

from bpim.migrate import migrate

ROOT = Path(__file__).resolve().parents[1]
TOKENS = {
    "alice": "test-alice-secret",
    "bob": "test-bob-secret",
    "carol": "test-carol-secret",
    "dave": "test-dave-secret",
}


@pytest.fixture
def database(tmp_path, monkeypatch):
    root = tmp_path / "archive"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("BPIM_ARCHIVE_ROOT", str(root))
    container = f"bpim-test-{uuid4().hex}"
    monkeypatch.setenv("BPIM_TEST_POSTGRES_CONTAINER", container)
    env = {**os.environ, "BPIM_POSTGRES_CONTAINER": container}
    dsn = subprocess.check_output(
        [ROOT / "scripts/postgres", "start"], env=env, text=True
    ).strip()
    try:
        yield dsn
    finally:
        subprocess.run([ROOT / "scripts/postgres", "stop"], env=env, check=True)


def role_dsn(dsn, role):
    return make_conninfo(dsn, user=role, password=role)


def arrangement(dsn):
    return psycopg.Connection[DictRow].connect(
        role_dsn(dsn, "bpim"), row_factory=dict_row
    )


@pytest.fixture
def predecessor_database(tmp_path, monkeypatch):
    root = tmp_path / "archive"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("BPIM_ARCHIVE_ROOT", str(root))
    env = {**os.environ, "BPIM_POSTGRES_CONTAINER": f"bpim-test-{uuid4().hex}"}
    bootstrap = subprocess.check_output(
        [ROOT / "scripts/postgres", "start", "--bootstrap"], env=env, text=True
    ).strip()
    try:
        yield bootstrap
    finally:
        subprocess.run([ROOT / "scripts/postgres", "stop"], env=env, check=True)


def predecessor_inventory(conn, version):
    """Compare all historical rows with exact private fields via digest only."""
    rows = conn.execute("""
        SELECT 'scope', md5(t::text) FROM bpim_scopes.scope t
        UNION ALL SELECT 'resource', md5(t::text) FROM bpim_scopes.resource t
        UNION ALL SELECT 'case', md5((to_jsonb(t) - 'cut')::text) FROM bpim_registry.casefile t
        UNION ALL SELECT 'factory', md5(t::text) FROM bpim_registry.create_request t
    """).fetchall()
    if version >= 2:
        rows += conn.execute("""
            SELECT 'revision', md5(t::text) FROM bpim_scopes.resource_revision t
            UNION ALL SELECT 'worker', md5(t::text) FROM bpim_registry.worker t
            UNION ALL SELECT 'lease', md5(t::text) FROM bpim_scopes.lease t
            UNION ALL SELECT 'receipt', md5(t::text) FROM bpim_registry.workflow_request t
        """).fetchall()
    if version >= 3:
        rows += conn.execute(
            "SELECT 'completion', md5(t::text) FROM bpim_scopes.completion t"
        ).fetchall()
    return sorted(rows)


def install_predecessor(bootstrap, predecessor, base):
    fixture = ROOT / "tests/fixtures/postgres"
    subprocess.run(
        [
            "psql",
            bootstrap,
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-1",
            "-f",
            str(fixture / f"issue-{predecessor}.sql"),
            "-f",
            str(fixture / f"issue-{predecessor}-data.sql"),
        ],
        env={**os.environ, "PGOPTIONS": f"-c bpim.fixture_base={base}"},
        check=True,
    )
    with psycopg.connect(bootstrap) as conn:
        tables = {
            f"{schema}.{table}"
            for schema, table in conn.execute(
                "SELECT schemaname, tablename FROM pg_tables WHERE schemaname IN ('bpim_registry', 'bpim_scopes')"
            )
        }
        expected = {
            "bpim_registry.casefile",
            "bpim_registry.create_request",
            "bpim_scopes.scope",
            "bpim_scopes.resource",
        }
        if predecessor >= 2:
            expected |= {
                "bpim_registry.worker",
                "bpim_registry.workflow_request",
                "bpim_scopes.lease",
                "bpim_scopes.resource_revision",
            }
        if predecessor == 3:
            expected.add("bpim_scopes.completion")
        assert tables == expected
        original = predecessor_inventory(conn, predecessor)
        conn.execute("""
            ALTER SCHEMA bpim_registry OWNER TO bpim_migration;
            ALTER SCHEMA bpim_scopes OWNER TO bpim_migration;
            DO $$ DECLARE t record; BEGIN
                FOR t IN SELECT schemaname, tablename FROM pg_tables
                    WHERE schemaname IN ('bpim_registry', 'bpim_scopes') LOOP
                    EXECUTE format('ALTER TABLE %I.%I OWNER TO bpim_migration', t.schemaname, t.tablename);
                END LOOP;
            END $$;
        """)
    migrate(role_dsn(bootstrap, "bpim_migration"))
    runtime = role_dsn(bootstrap, "bpim_app")
    with psycopg.connect(runtime) as conn:
        assert conn.execute("SELECT current_user").fetchone() == ("bpim_app",)
        assert predecessor_inventory(conn, predecessor) == original
        assert conn.execute(
            "SELECT version FROM bpim_registry.migration ORDER BY version"
        ).fetchall() == [(1,), (2,), (3,), (4,), (5,)]
    return runtime


def migration_snapshot(dsn):
    with psycopg.connect(dsn) as conn:
        return (
            predecessor_inventory(conn, 3),
            conn.execute(
                "SELECT * FROM bpim_registry.migration ORDER BY version"
            ).fetchall(),
            conn.execute(
                "SELECT * FROM bpim_scopes.journal ORDER BY scope_id, sequence"
            ).fetchall(),
        )


@contextmanager
def service(dsn, base, fail_request=None):
    env = {
        **os.environ,
        "BPIM_DATABASE_URL": dsn,
        "BPIM_BASE_URL": base,
        "BPIM_PORT": base.rsplit(":", 1)[1],
        "BPIM_HOST": "127.0.0.1",
        "BPIM_CREDENTIALS": json.dumps(TOKENS),
    }
    for name in (
        "BPIM_MIGRATION_DATABASE_URL",
        "BPIM_BOOTSTRAP_DATABASE_URL",
        "BPIM_ARRANGEMENT_DATABASE_URL",
        "BPIM_STORAGE_DATABASE_URL",
        "BPIM_IMPORT_DATABASE_URL",
        "BPIM_VERIFIER_DATABASE_URL",
        "BPIM_DESTINATION_VERIFIER_DATABASE_URL",
        "BPIM_DESTINATION_ARCHIVE_ROOT",
        "BPIM_RESTORE_PRINCIPALS",
        "BPIM_RESTORE_FAIL_STAGE",
        "BPIM_TEST_POSTGRES_CONTAINER",
    ):
        env.pop(name, None)
    env.pop("BPIM_FAIL_REQUEST", None)
    if fail_request:
        env["BPIM_FAIL_REQUEST"] = fail_request
    process = subprocess.Popen(
        [Path(sys.executable).with_name("bpim-service")], env=env
    )
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail(f"Service exited with {process.returncode}")
            try:
                if httpx.get(f"{base}/health", timeout=1).status_code == 200:
                    break
            except httpx.RequestError:
                pass
            time.sleep(0.2)
        else:
            pytest.fail("Service readiness timed out")
        yield
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def cli(base, principal, *args, data=None):
    env = {**os.environ, "BPIM_TOKEN": TOKENS[principal]}
    result = subprocess.check_output(
        [Path(sys.executable).with_name("bpim"), "--url", base, *args],
        env=env,
        text=True,
        input=json.dumps(data) if data is not None else None,
    )
    return json.loads(result)


def headers(principal):
    return {"Authorization": f"Bearer {TOKENS[principal]}"}


# The archive suite still shares these setup and observation helpers.
def origin():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{sock.getsockname()[1]}"


def connect(dsn):
    return psycopg.Connection[DictRow].connect(dsn, row_factory=dict_row)


def scope_id(case):
    return case["address"].rstrip("/").rsplit("/", 1)[1]


def counts(dsn, case):
    with connect(dsn) as conn:
        row = conn.execute(
            """SELECT
            (SELECT count(*) FROM bpim_scopes.resource WHERE scope_id = %(scope)s) AS resources,
            (SELECT count(*) FROM bpim_scopes.resource_revision WHERE scope_id = %(scope)s) AS revisions,
            (SELECT count(*) FROM bpim_registry.workflow_request WHERE case_id = %(case)s) AS receipts,
            (SELECT count(*) FROM bpim_scopes.lease WHERE scope_id = %(scope)s) AS leases,
            (SELECT count(*) FROM bpim_registry.worker WHERE case_id = %(case)s) AS workers""",
            {"scope": scope_id(case), "case": case["id"]},
        ).fetchone()
        assert row is not None
        return row


def expire(dsn, case, task):
    # Controlled expiry fixture, using the database clock.
    with arrangement(dsn) as conn:
        conn.execute(
            "UPDATE bpim_scopes.lease SET deadline = clock_timestamp() - interval '1 second' "
            "WHERE scope_id = %s AND occurrence_id = %s",
            (scope_id(case), task),
        )


def refused(code, method, *args, status=409, **kwargs):
    with pytest.raises(httpx.HTTPStatusError) as failure:
        method(*args, **kwargs)
    assert failure.value.response.status_code == status
    assert failure.value.response.json()["code"] == code
    assert "token" not in failure.value.response.json()


def setup_case(owner):
    case = owner.create("case", "Execution case")
    for worker in ("bob", "carol"):
        assert owner.grant_worker(case, f"grant-{worker}", worker) == {"worker": worker}
    plan = owner.put_revision(case, "plan-v1", "plan", "plan", {"steps": ["verify"]})
    input_ref = owner.put_revision(
        case, "input-v1", "input", "input", {"commit": "first"}
    )
    guidance = owner.put_revision(
        case, "guidance-v1", "guidance", "guidance", {"rule": "test"}
    )
    return case, plan, input_ref, guidance


COMMIT = "a" * 40


REVIEW = {"required": True, "approvers": ["dave"]}
GATES = {"review": REVIEW, "other": {"required": True, "approvers": ["erin"]}}


@pytest.fixture
def humans(monkeypatch):
    monkeypatch.setenv("BPIM_HUMANS", json.dumps(["dave", "erin"]))
    monkeypatch.setitem(TOKENS, "erin", "test-erin-secret")


def configure(owner, case, key, gates, legacy_base=None):
    return owner.workflow(
        case,
        "configure-policy",
        key,
        gates=gates,
        plan_gate="review",
        legacy_base=legacy_base,
    )


def propose(owner, case, key, active, plan):
    return owner.workflow(case, "propose-plan", key, base=active, plan=plan)


def decide(human, case, key, proposal, active, decision="approve"):
    return human.workflow(
        case, "decide-plan", key, proposal=proposal, base=active, decision=decision
    )


def submission(refs=(), *, verdict="passed", commit=COMMIT, amendment=None):
    return {
        "verdict": verdict,
        "commit": commit,
        "evidence": {
            "command": ["integration-test"],
            "exit_code": int(verdict == "failed"),
        },
        "refs": list(refs),
        "amendment": amendment,
    }


def state(dsn, case):
    # Retain fingerprints of all affected rows, including private proof and receipt
    # data. Assertion failures can show the changed rows without disclosing tokens.
    with connect(dsn) as conn:
        return conn.execute(
            """SELECT 'case' AS relation, md5(t::text) AS fingerprint
            FROM bpim_registry.casefile t WHERE id = %(case)s
            UNION ALL SELECT 'worker', md5(t::text)
            FROM bpim_registry.worker t WHERE case_id = %(case)s
            UNION ALL SELECT 'receipt', md5(t::text)
            FROM bpim_registry.workflow_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'resource', md5(t::text)
            FROM bpim_scopes.resource t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'revision', md5(t::text)
            FROM bpim_scopes.resource_revision t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'lease', md5(t::text)
            FROM bpim_scopes.lease t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'completion', md5(t::text)
            FROM bpim_scopes.completion t WHERE scope_id = %(scope)s
            ORDER BY relation, fingerprint""",
            {"case": case["id"], "scope": scope_id(case)},
        ).fetchall()


FIXTURES = Path(__file__).parent / "fixtures" / "definitions"


def arguments(file, format, source_id="A", name="checks"):
    return {
        "name": name,
        "source_id": source_id,
        "format": format,
        "source": (FIXTURES / file).read_bytes().decode(),
    }
