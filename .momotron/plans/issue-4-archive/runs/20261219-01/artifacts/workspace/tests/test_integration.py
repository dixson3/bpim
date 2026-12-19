import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Barrier
from urllib.parse import urljoin
from uuid import uuid4

import httpx
import jsonschema
import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from psycopg.rows import DictRow, dict_row

from bpim import BDP_REVISION
from bpim.client import Client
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


def wire_read(case, principal, **kwargs):
    return httpx.get(
        urljoin(case["address"], "casefile"), headers=headers(principal), **kwargs
    )


def assert_missing(response):
    assert response.status_code == 404
    assert response.json()["code"] == "resource-not-found"
    assert response.headers["content-type"] == "application/problem+json"


def snapshot(dsn):
    with psycopg.Connection[DictRow].connect(dsn, row_factory=dict_row) as conn:
        return {
            "scopes": conn.execute(
                "SELECT * FROM bpim_scopes.scope ORDER BY id"
            ).fetchall(),
            "resources": conn.execute(
                "SELECT * FROM bpim_scopes.resource ORDER BY scope_id"
            ).fetchall(),
            "cases": conn.execute(
                "SELECT * FROM bpim_registry.casefile ORDER BY id"
            ).fetchall(),
            "requests": conn.execute(
                "SELECT * FROM bpim_registry.create_request ORDER BY principal, request_id"
            ).fetchall(),
        }


def assert_mapping(dsn, principal, key, case):
    data = snapshot(dsn)
    requests = [
        r
        for r in data["requests"]
        if (r["principal"], r["request_id"]) == (principal, key)
    ]
    assert len(requests) == 1 and requests[0]["case_id"] == case["id"]
    mappings = [r for r in data["cases"] if r["id"] == case["id"]]
    assert len(mappings) == 1
    mapping = mappings[0]
    assert mapping["owner"] == principal and mapping["address"] == case["address"]
    assert mapping["generation"] == case["generation"] == 1
    assert mapping["state"] == case["state"] == "active"
    assert case["address"].endswith("/" + mapping["scope_id"] + "/")
    assert sum(s["id"] == mapping["scope_id"] for s in data["scopes"]) == 1
    assert sum(r["scope_id"] == mapping["scope_id"] for r in data["resources"]) == 1
    assert (
        len(data["scopes"])
        == len(data["resources"])
        == len(data["cases"])
        == len(data["requests"])
    )


def test_casefile_lifecycle(database):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{sock.getsockname()[1]}"
    with service(database, base, fail_request="recover"):
        alice = cli(
            base, "alice", "create", "--title", "Alice case", "--request-id", "shared"
        )
        bob = cli(
            base, "bob", "create", "--title", "Bob case", "--request-id", "shared"
        )
        assert alice["id"] != bob["id"] and alice["address"] != bob["address"]
        original = {}
        for principal, case, title in [
            ("alice", alice, "Alice case"),
            ("bob", bob, "Bob case"),
        ]:
            assert cli(base, principal, "list") == [case]
            assert cli(base, principal, "open", case["id"]) == case
            assert (
                cli(
                    base,
                    principal,
                    "create",
                    "--title",
                    title,
                    "--request-id",
                    "shared",
                )
                == case
            )
            with Client(base, TOKENS[principal]) as client:
                original[principal] = client.show(
                    case, {"scope": case["address"], "id": "casefile"}
                )
                assert original[principal]["body"] == {"title": title}
                assert_mapping(database, principal, "shared", case)
        assert (
            cli(base, "alice", "show", alice["id"], "--scope", alice["address"])
            == original["alice"]
        )
        foreign = httpx.get(
            f"{base}/bpim/v1/casefiles/{bob['id']}", headers=headers("alice")
        )
        unknown = httpx.get(
            f"{base}/bpim/v1/casefiles/{uuid4()}", headers=headers("alice")
        )
        assert_missing(foreign)
        assert_missing(unknown)
        assert foreign.json() == unknown.json()
        foreign_resource = wire_read(bob, "alice")
        unknown_resource = httpx.get(
            f"{base}/scopes/{uuid4()}/casefile", headers=headers("alice")
        )
        assert_missing(foreign_resource)
        assert_missing(unknown_resource)
        assert foreign_resource.json() == unknown_resource.json()
        with Client(base, TOKENS["alice"]) as client:
            with pytest.raises(ValueError):
                client.show(alice, {"scope": bob["address"], "id": "casefile"})
            with pytest.raises(httpx.HTTPStatusError) as conflict:
                client.create("shared", "changed title")
            assert conflict.value.response.status_code == 409
        assert httpx.get(f"{base}/bpim/v1/casefiles").status_code == 401
        assert httpx.get(urljoin(bob["address"], "casefile")).status_code == 401
        assert wire_read(bob, "bob").json() == original["bob"]

        barrier = Barrier(2)

        def concurrent_create():
            with Client(base, TOKENS["alice"]) as client:
                barrier.wait(timeout=10)
                return client.create("concurrent", "Concurrent case")

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(concurrent_create)
            second = pool.submit(concurrent_create)
            concurrent = first.result(timeout=20)
            assert second.result(timeout=20) == concurrent
        assert_mapping(database, "alice", "concurrent", concurrent)
        before_failure = snapshot(database)
        with Client(base, TOKENS["alice"]) as client:
            with pytest.raises(httpx.HTTPStatusError) as failure:
                client.create("recover", "Recovered case")
            assert failure.value.response.status_code == 503
        assert snapshot(database) == before_failure
        assert wire_read(bob, "bob").json() == original["bob"]

        # Exercise BDP directly from the registry-returned scope URL and validate
        # the response against the exact pinned generated Core schema.
        baseline_bytes = (ROOT / "src/bpim/baseline/core.openapi.json").read_bytes()
        assert (
            hashlib.sha256(baseline_bytes).hexdigest()
            == "4336fdd7ffb06c15fe852ca45dff5647f5b8c6ddbfcbe254d7d32277ae913db2"
        )
        baseline = json.loads(baseline_bytes)
        get = baseline["paths"]["/{id}"]["get"]
        response = wire_read(alice, "alice")
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/json"
        assert response.headers["bdp-revision"] == BDP_REVISION
        assert response.headers["bdp-cause"]
        assert response.headers["etag"] == f'"{response.json()["id"]["rev"]}"'
        assert response.json() == original["alice"]
        schema = get["responses"]["200"]["content"]["application/json"]["schema"]
        jsonschema.Draft202012Validator(
            {**schema, "components": baseline["components"]}
        ).validate(response.json())
        rev = response.json()["id"]["rev"]
        assert (
            wire_read(alice, "alice", params={"revision": rev}).json()
            == response.json()
        )
        assert_missing(wire_read(alice, "alice", params={"revision": "unknown"}))
        invalid = wire_read(alice, "alice", params={"include": "/body"})
        assert (
            invalid.status_code == 400 and invalid.json()["code"] == "invalid-parameter"
        )
        problem_schema = get["responses"]["404"]["content"]["application/problem+json"][
            "schema"
        ]
        jsonschema.Draft202012Validator(
            {**problem_schema, "components": baseline["components"]}
        ).validate(foreign_resource.json())

    with service(database, base):
        assert snapshot(database) == before_failure
        for principal, case, title in [
            ("alice", alice, "Alice case"),
            ("bob", bob, "Bob case"),
        ]:
            reopened = cli(base, principal, "open", case["id"])
            assert reopened == case
            assert wire_read(reopened, principal).json() == original[principal]
            assert (
                cli(
                    base,
                    principal,
                    "create",
                    "--title",
                    title,
                    "--request-id",
                    "shared",
                )
                == case
            )
        with Client(base, TOKENS["alice"]) as client:
            assert client.create("concurrent", "Concurrent case") == concurrent
            recovered = client.create("recover", "Recovered case")
            assert client.create("recover", "Recovered case") == recovered
            assert client.show(
                recovered, {"scope": recovered["address"], "id": "casefile"}
            )["body"] == {"title": "Recovered case"}
        assert_mapping(database, "alice", "recover", recovered)
        assert len(snapshot(database)["scopes"]) == len(before_failure["scopes"]) + 1
        assert wire_read(bob, "bob").json() == original["bob"]
        assert cli(base, "bob", "list") == [bob]
        assert {c["id"] for c in cli(base, "alice", "list")} == {
            alice["id"],
            concurrent["id"],
            recovered["id"],
        }
