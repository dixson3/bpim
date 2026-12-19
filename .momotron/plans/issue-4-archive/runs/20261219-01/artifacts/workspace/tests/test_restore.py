"""Isolated archive restore, original-authority replay and activation integration."""

import json
import os
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from threading import Thread
from time import monotonic, sleep
from uuid import uuid4

import psycopg
import pytest
from archive_fixture import BINARY_EVIDENCE, populate_archive
from cryptography.fernet import Fernet
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_archive import (
    key_config,
    operator_repair,
    private_equal,
    require_absent,
    source_inventory,
)
from test_completion import decide, submission
from test_integration import (  # noqa: F401
    ROOT,
    TOKENS,
    arrangement,
    cli,
    database,
    role_dsn,
    service,
)
from test_workflow import connect, origin, refused, scope_id

from bpim.archive_storage import ArchiveError, ArchiveStorage, sha256
from bpim.client import Client
from bpim.private_archive import encrypt_payload, load_cipher, read_private_package
from bpim.restore import destination_id, restore_archive, verify_restored

AUTHORITIES = {"owner": "alice", "workers": ["bob"], "humans": ["dave"]}


def operator_env(**config):
    return {
        **{
            name: value
            for name, value in os.environ.items()
            if not name.startswith(("BPIM_", "PG"))
        },
        **{name: str(value) for name, value in config.items()},
    }


def network_isolation_available():
    return (
        shutil.which("bwrap") is not None
        and subprocess.run(
            ["bwrap", "--unshare-net", "--ro-bind", "/", "/", "--", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )


def operator_cli(env, *args, isolated=False, writable=None):
    command = [str(Path(sys.executable).with_name("bpim")), *args]
    if isolated:
        sandbox = ["bwrap", "--unshare-net", "--ro-bind", "/", "/"]
        if writable is not None:
            sandbox.extend(("--bind", str(writable), str(writable)))
        command = [*sandbox, "--", *command]
    result = subprocess.run(
        command,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        pytest.fail("Restore operator CLI failed")
    return json.loads(result.stdout)


@contextmanager
def isolated_destination_socket(dsn):
    """Expose just the destination DB to a network-isolated CLI via a Unix socket."""
    params = conninfo_to_dict(dsn)
    peer_address = (str(params["host"]), int(str(params["port"])))

    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with socket.create_connection(peer_address, timeout=10) as peer:
                    peer.settimeout(None)
                    active = {self.request, peer}
                    while active:
                        readable, _, _ = select.select(list(active), [], [], 10)
                        for sender in readable:
                            receiver = peer if sender is self.request else self.request
                            packet = sender.recv(65536)
                            if packet:
                                receiver.sendall(packet)
                            else:
                                active.remove(sender)
                                receiver.shutdown(socket.SHUT_WR)
            except OSError:
                return

    with tempfile.TemporaryDirectory(prefix=".dbsock-", dir=ROOT) as folder:
        path = Path(folder) / f".s.PGSQL.{params['port']}"
        with socketserver.ThreadingUnixStreamServer(str(path), Relay) as server:
            server.daemon_threads = True
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                params.pop("hostaddr", None)
                yield make_conninfo(**{**params, "host": folder})
            finally:
                server.shutdown()
                thread.join(timeout=5)


@contextmanager
def stop_import_commit(dsn):
    # Pause the actual restore transaction after imported rows and state are
    # installed but before the provenance receipt commits.
    with arrangement(dsn) as conn:
        conn.execute("""
            CREATE FUNCTION bpim_registry.test_pause_import() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_advisory_xact_lock(884491); RETURN NEW; END $$;
            CREATE TRIGGER pause_import BEFORE INSERT ON bpim_registry.restored_from
            FOR EACH ROW EXECUTE FUNCTION bpim_registry.test_pause_import();
        """)
    try:
        with arrangement(dsn) as barrier:
            barrier.execute("SELECT pg_advisory_xact_lock(884491)")
            try:
                yield
            finally:
                barrier.rollback()
    finally:
        with arrangement(dsn) as conn:
            conn.execute(
                "DROP TRIGGER pause_import ON bpim_registry.restored_from; DROP FUNCTION bpim_registry.test_pause_import()"
            )


def wait_import_pause(dsn):
    deadline = monotonic() + 10
    while monotonic() < deadline:
        with arrangement(dsn) as conn:
            if conn.execute(
                "SELECT 1 FROM pg_stat_activity WHERE usename = 'bpim_import' AND wait_event = 'advisory' AND query LIKE '%%bpim_registry.import_archive%%'"
            ).fetchone():
                return
        sleep(0.03)
    pytest.fail("Restore did not reach the precommit barrier")


@contextmanager
def destination_database(tmp_path):
    root = tmp_path / "destination-storage"
    root.mkdir(mode=0o700)
    env = {
        **os.environ,
        "BPIM_POSTGRES_CONTAINER": f"bpim-restore-{uuid4().hex}",
    }
    dsn = subprocess.check_output(
        [ROOT / "scripts/postgres", "start"], env=env, text=True
    ).strip()
    try:
        yield dsn, root
    finally:
        subprocess.run([ROOT / "scripts/postgres", "stop"], env=env, check=True)


def destination_key(tmp_path, source_key):
    folder = tmp_path / "destination-key"
    folder.mkdir(mode=0o700)
    key = folder / "archive.key"
    shutil.copyfile(source_key, key)
    key.chmod(0o600)
    return key


@contextmanager
def destination_service(dsn, base, root, monkeypatch, credentials, fail_request=None):
    # Independently administered credentials, including another configured human.
    with monkeypatch.context() as config:
        config.setenv("BPIM_ARCHIVE_ROOT", str(root))
        config.delenv("BPIM_ARCHIVE_KEY_FILE", raising=False)
        config.setenv("BPIM_HUMANS", '["dave", "erin"]')
        for name, secret in credentials.items():
            config.setitem(TOKENS, name, secret)
        with service(dsn, base, fail_request=fail_request):
            yield credentials


def snapshot_database(dsn):
    # Include any import control tables and the entire factory/scope inventory.
    # Hash raw rows so even a failing rollback assertion cannot expose receipts.
    with arrangement(dsn) as conn:
        return conn.execute("""
            SELECT 'scope' AS relation, md5(t::text) AS digest FROM bpim_scopes.scope t
            UNION ALL SELECT 'resource', md5(t::text) FROM bpim_scopes.resource t
            UNION ALL SELECT 'revision', md5(t::text) FROM bpim_scopes.resource_revision t
            UNION ALL SELECT 'direct', md5(t::text) FROM bpim_scopes.direct_revision t
            UNION ALL SELECT 'counter', md5(t::text) FROM bpim_scopes.scope_counter t
            UNION ALL SELECT 'journal', md5(t::text) FROM bpim_scopes.journal t
            UNION ALL SELECT 'lease', md5(t::text) FROM bpim_scopes.lease t
            UNION ALL SELECT 'historical-lease', md5(t::text) FROM bpim_scopes.historical_lease t
            UNION ALL SELECT 'completion', md5(t::text) FROM bpim_scopes.completion t
            UNION ALL SELECT 'blob', md5(t::text) FROM bpim_scopes.blob t
            UNION ALL SELECT 'case', md5(t::text) FROM bpim_registry.casefile t
            UNION ALL SELECT 'worker', md5(t::text) FROM bpim_registry.worker t
            UNION ALL SELECT 'factory', md5(t::text) FROM bpim_registry.create_request t
            UNION ALL SELECT 'receipt', md5(t::text) FROM bpim_registry.workflow_request t
            UNION ALL SELECT 'lifecycle', md5(t::text) FROM bpim_registry.lifecycle_request t
            UNION ALL SELECT 'activation', md5(t::text) FROM bpim_registry.activation_request t
            UNION ALL SELECT 'archive', md5(t::text) FROM bpim_registry.archive_catalog t
            UNION ALL SELECT 'installation', md5(t::text) FROM bpim_registry.installation t
            UNION ALL SELECT 'provenance', md5(t::text) FROM bpim_registry.restored_from t
            UNION ALL SELECT 'verification', md5(t::text) FROM bpim_registry.restore_verification t
            UNION ALL SELECT 'migration', md5(t::text) FROM bpim_registry.migration t
            ORDER BY relation, digest
        """).fetchall()


def read_pins(owner, case, tables):
    # Traverse *every* original serialized revision and every unqualified head.
    return {
        "revisions": [
            owner.show(case, {"id": row["id"], "rev": row["rev"]})
            for row in tables["resource_revision"]
        ],
        "heads": [owner.show(case, {"id": row["id"]}) for row in tables["resource"]],
    }


def assert_restored_inventory(dsn, restored, expected_identity, source):
    identity, (tables, raw) = source_inventory(dsn, restored)
    expected_tables, expected_raw = source
    private_equal(identity, expected_identity)
    # The original routing address is provenance. The destination serves the
    # same scope at its own origin, in a different lifecycle state.
    expected_case = {
        **expected_tables["casefile"][0],
        "address": restored["address"],
        "state": "replay-only",
    }
    private_equal(tables["casefile"], [expected_case])
    assert not raw["lease"]
    with connect(dsn) as conn:
        historical = conn.execute(
            "SELECT to_jsonb(t)::text AS row FROM bpim_scopes.historical_lease t WHERE scope_id = %s ORDER BY 1",
            (restored["scope_id"],),
        ).fetchall()
        provenance = conn.execute(
            "SELECT source_address FROM bpim_registry.restored_from WHERE case_id = %s",
            (restored["id"],),
        ).fetchone()
    private_equal([row["row"] for row in historical], expected_raw["lease"])
    assert provenance is not None
    private_equal(
        provenance["source_address"], expected_tables["casefile"][0]["address"]
    )
    private_equal(
        {name: rows for name, rows in raw.items() if name not in ("casefile", "lease")},
        {
            name: rows
            for name, rows in expected_raw.items()
            if name not in ("casefile", "lease")
        },
    )
    # Cross-check the acceptance record independently of the generic keyed
    # receipt lookup; two keys are intentionally bound to one accepted attempt.
    completions = tables["completion"]
    receipts = [
        row for row in tables["workflow_request"] if row["operation"] == "complete"
    ]
    assert len(completions) == 1 and len(receipts) == 2
    for receipt in receipts:
        args = receipt["arguments"]
        private_equal(
            completions[0],
            {
                "scope_id": restored["scope_id"],
                "generation": receipt["generation"],
                "attempt_id": args["attempt_id"],
                "occurrence_id": args["occurrence_id"],
                "worker": receipt["principal"],
                "token_hash": sha256(args["token"].encode()),
                "submission": args["submission"],
                "result": receipt["result"],
            },
        )


def second_completion(worker, fixture):
    private_equal(
        worker.complete(
            fixture["case"],
            "lint-complete-second-key",
            fixture["lint"]["id"],
            fixture["lint_grant"],
            fixture["lint_submission"],
        ),
        fixture["lint_ack"],
    )


def archive_arguments(identity, record):
    return {
        "identity": identity,
        "inspection_digest": record["inspection"]["digest"],
        "private_digest": record["resumable"]["digest"],
    }


def restore_cli(
    env, bundle, target, base, identity, record, *, isolated=False, writable=None
):
    return operator_cli(
        env,
        "restore",
        "--bundle",
        str(bundle),
        "--destination-id",
        target,
        "--destination-origin",
        base,
        "--case-id",
        identity["case_id"],
        "--scope-id",
        identity["scope_id"],
        "--generation",
        str(identity["generation"]),
        "--cut",
        str(identity["cut"]),
        "--inspection-digest",
        record["inspection"]["digest"],
        "--private-digest",
        record["resumable"]["digest"],
        isolated=isolated,
        writable=writable,
    )


def verify_copy(
    source_dsn, dest_dsn, source_root, dest_root, key, target, identity, record
):
    return verify_restored(
        role_dsn(source_dsn, "bpim_verifier"),
        role_dsn(dest_dsn, "bpim_verifier"),
        source_root,
        dest_root,
        key,
        destination_id=target,
        **archive_arguments(identity, record),
    )


def read_workflow(owner, case, fixture):
    first, second = fixture["first"], fixture["second"]
    private_equal(first["template"], second["template"])
    template = owner.show(case, first["template"])["body"]
    private_equal(template["definition"], fixture["definition"])
    assert template["graph"]["steps"][0]["title"] == "Lint {{repo}}"
    private_equal(
        owner.show(case, {"id": fixture["definition"]["id"]})["id"],
        fixture["newer_definition"],
    )
    runs = []
    for ack, repo in [(first, "one"), (second, "two")]:
        invocation = owner.show(case, ack["invocation"])["body"]
        private_equal(invocation["definition"], fixture["definition"])
        private_equal(invocation["run"], ack["run"])
        private_equal(invocation["template"], first["template"])
        private_equal(invocation["bindings"]["supplied"], {"repo": repo})
        private_equal(invocation["bindings"]["resolved"], {"repo": repo})
        historical = owner.show(case, ack["run"])
        private_equal(historical["body"]["steps"], ack["steps"])
        head = owner.show(case, {"id": ack["run"]["id"]})
        runs.append(head)
        for name, step in ack["steps"].items():
            input_body = owner.show(case, step["input"])["body"]
            occurrence = owner.show(case, step["occurrence"])["body"]
            private_equal(occurrence["inputs"], [step["input"]])
            private_equal(occurrence["dispatch"], input_body["dispatch"])
            assert input_body["step"]["title"] == f"{name.title()} {repo}"
    assert runs[0]["id"] != first["run"]
    private_equal(runs[1]["id"], second["run"])
    assert runs[0]["body"]["steps"]["lint"]["state"] == "completed"
    assert all(step["state"] == "open" for step in runs[1]["body"]["steps"].values())
    assert all("outcome" not in step for step in runs[1]["body"]["steps"].values())
    lint_ack, grant = fixture["lint_ack"], fixture["lint_grant"]
    outcome = owner.show(case, lint_ack["outcome"])["body"]
    evidence = owner.show(case, lint_ack["evidence"])["body"]
    assert outcome["verdict"] == evidence["verdict"] == "passed"
    private_equal(outcome["evidence"], lint_ack["evidence"])
    private_equal(outcome["attempt"], grant["attempt"])
    private_equal(evidence["attempt"], grant["attempt"])
    attempt = owner.show(case, grant["attempt"])["body"]
    private_equal(attempt["inputs"], [first["steps"]["lint"]["input"]])
    private_equal(attempt["dispatch"], outcome["dispatch"])
    decision = fixture["decision"]
    proposal = owner.show(case, decision["proposal"])["body"]
    private_equal(proposal["decision"], decision["decision"])
    decided = owner.show(case, decision["decision"])["body"]
    private_equal(decided["proposal"], fixture["proposal"])
    private_equal(decided["base"], fixture["active_base"])
    assert decided["decision"] == "approve"
    active = owner.show(case, {"id": "workflow/active-plan"})
    private_equal(active["id"], decision["active"])
    private_equal(active["body"]["decision"], decision["decision"])
    private_equal(
        owner.show(case, active["body"]["plan"])["body"]["formula_pins"],
        [fixture["definition"]],
    )
    private_equal(
        owner.show(case, fixture["tombstone"])["body"]["previous"],
        fixture["disposable"],
    )
    private_equal(
        owner.show(case, {"id": fixture["disposable"]["id"]})["id"],
        fixture["tombstone"],
    )
    private_equal(
        owner.show(case, fixture["historical"])["body"], fixture["first_body"]
    )
    private_equal(owner.show(case, fixture["current"])["body"], fixture["second_body"])
    private_equal(
        owner.show(case, {"id": fixture["historical"]["id"]})["id"], fixture["current"]
    )
    held = owner.show(case, fixture["held_grant"]["attempt"])["body"]
    private_equal(held["inputs"], [fixture["historical"]])
    private_equal(owner.show(case, held["inputs"][0])["body"], fixture["first_body"])


def replay(owner, worker, human, restored, fixture):
    assert worker.candidates() == []
    assert worker.ready(restored)["ready"] == []
    private_equal(
        owner.create("archive-A", "Archive source A"), owner.open(restored["id"])
    )
    refused("request-conflict", owner.create, "archive-A", "Changed title")
    refused("replay-only", owner.create, "fresh-factory", "New case")
    provenance = owner.restore_status(restored["id"])
    assert provenance["state"] == "replay-only"
    private_equal(provenance["source"]["address"], fixture["case"]["address"])
    private_equal(provenance["source"]["private_digest"], restored["private_digest"])
    refused("owner-required", worker.restore_status, restored["id"], status=403)
    for key, pin, grant in [
        ("lint-claim", fixture["lint"], fixture["lint_grant"]),
        ("held-claim", fixture["held"], fixture["held_grant"]),
        ("expired-claim", fixture["replaced"], fixture["expired_grant"]),
        ("replacement-claim", fixture["replaced"], fixture["replacement_grant"]),
    ]:
        # Qualified local pins normalize to the original saved unqualified call.
        private_equal(
            worker.claim(restored, key, {**pin, "scope": restored["address"]}, 3600),
            grant,
        )
        private_equal(
            worker.claim(
                restored, key, {**pin, "scope": fixture["case"]["address"]}, 3600
            ),
            grant,
        )
    for address in (restored["address"], fixture["case"]["address"]):
        private_equal(
            owner.put_revision(
                restored,
                "plan",
                "plan",
                "plan",
                {"formula_pins": [{**fixture["definition"], "scope": address}]},
            ),
            fixture["plan"],
        )
    for key in ("lint-complete", "lint-complete-second-key"):
        private_equal(
            worker.complete(
                restored,
                key,
                fixture["lint"]["id"],
                fixture["lint_grant"],
                fixture["lint_submission"],
            ),
            fixture["lint_ack"],
        )
    private_equal(
        decide(
            human,
            restored,
            "decide",
            {**fixture["proposal"], "scope": fixture["case"]["address"]},
            {**fixture["active_base"], "scope": restored["address"]},
        ),
        fixture["decision"],
    )
    private_equal(
        owner.workflow(
            restored,
            "put-revision",
            "input-old",
            id=fixture["historical"]["id"],
            kind="input",
            body=fixture["first_body"],
        ),
        fixture["historical"],
    )


def old_grant_calls(worker, restored, fixture, code):
    for task, grant in [
        (fixture["held"], fixture["held_grant"]),
        (fixture["replaced"], fixture["expired_grant"]),
        (fixture["replaced"], fixture["replacement_grant"]),
    ]:
        refused(
            code, worker.heartbeat, restored, "fresh-heartbeat", task["id"], grant, 60
        )
        refused(code, worker.release, restored, "fresh-release", task["id"], grant)
        refused(
            code,
            worker.complete,
            restored,
            "fresh-complete",
            task["id"],
            grant,
            submission(),
        )


def test_repaired_archive_restore_replay_and_activation(
    database,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    key = key_config(tmp_path, monkeypatch)
    source_root = Path(os.environ["BPIM_ARCHIVE_ROOT"])
    storage = ArchiveStorage(source_root)
    monkeypatch.setenv("BPIM_HUMANS", '["dave", "erin"]')
    monkeypatch.setitem(TOKENS, "erin", "test-erin-secret")
    source_base = origin()
    with (
        service(database, source_base),
        Client(source_base, TOKENS["alice"]) as source_owner,
        Client(source_base, TOKENS["bob"]) as source_worker,
        Client(source_base, TOKENS["dave"]) as source_human,
        Client(source_base, TOKENS["erin"]) as source_other_human,
    ):
        fixture = populate_archive(source_owner, source_worker, source_human, database)
        second_completion(source_worker, fixture)
        case, other = fixture["case"], fixture["other"]
        closed = cli(
            source_base,
            "alice",
            "workflow",
            case["id"],
            "close",
            "--generation",
            str(case["generation"]),
            "--request-id",
            "close",
            data={"scope_id": scope_id(case), "decision": "archive source"},
        )
        other_grant = source_worker.claim(
            other, "held-claim", fixture["other_task"], 3600
        )
        registration = fixture["registration"]
        locator = storage.blob_path(scope_id(case), registration["digest"])
        backup = tmp_path / "repair.blob"
        backup.write_bytes(BINARY_EVIDENCE)
        backup.chmod(0o600)
        before_seal = source_inventory(database, case)
        locator.unlink()
        refused("missing-blob", source_owner.seal_case, closed, "seal")
        repaired_before_seal = operator_repair(
            database, source_root, case, registration, backup
        )
        assert repaired_before_seal.returncode == 0
        private_equal(source_inventory(database, case), before_seal)
        sealed = cli(
            source_base,
            "alice",
            "workflow",
            case["id"],
            "seal",
            "--generation",
            str(case["generation"]),
            "--request-id",
            "seal",
            data={"scope_id": scope_id(closed)},
        )
        identity, inventory = source_inventory(database, case)
        expected_pins = read_pins(source_owner, sealed, inventory[0])
        source_worker.heartbeat(
            other, "before-export", fixture["other_task"]["id"], other_grant, 3600
        )
        locator.unlink()
        refused("missing-blob", source_owner.export_archive, sealed)
        assert source_owner.archive_status(sealed)["status"] == "sealed-unexported"
        repair = operator_repair(
            database, source_root, case, registration, backup, sealed["cut"]
        )
        assert repair.returncode == 0
        private_equal(source_inventory(database, case), (identity, inventory))
        archive_cli_args = (
            "--scope-id",
            identity["scope_id"],
            "--generation",
            str(identity["generation"]),
            "--cut",
            str(identity["cut"]),
        )
        record = cli(
            source_base, "alice", "archive", case["id"], "export", *archive_cli_args
        )
        refused("owner-required", source_human.export_archive, sealed, status=403)
        refused(
            "resource-not-found", source_other_human.export_archive, sealed, status=404
        )
        source_worker.heartbeat(
            other, "before-verification", fixture["other_task"]["id"], other_grant, 3600
        )
        bundle = tmp_path / "transported-bundle"
        shutil.copytree(storage.bundle_path(record["locator"]), bundle)
        isolated = network_isolation_available()
        manifest = operator_cli(
            operator_env(),
            "inspect",
            str(bundle / "inspection"),
            "--expected-digest",
            record["inspection"]["digest"],
            isolated=isolated,
        )
        require_absent(
            json.dumps(manifest).encode(),
            [
                fixture["historical"]["id"],
                fixture["lint_grant"]["token"],
                *TOKENS.values(),
            ],
        )

        with destination_database(tmp_path) as (dest_dsn, dest_root):
            dest_key = destination_key(tmp_path, key)
            target = destination_id(role_dsn(dest_dsn, "bpim_import"))
            assert target != destination_id(role_dsn(database, "bpim_import"))
            dest_base = origin()
            env = operator_env(
                BPIM_IMPORT_DATABASE_URL=role_dsn(dest_dsn, "bpim_import"),
                BPIM_ARCHIVE_ROOT=dest_root,
                BPIM_ARCHIVE_KEY_FILE=dest_key,
                BPIM_RESTORE_PRINCIPALS=json.dumps(AUTHORITIES),
            )
            reported = operator_cli(env, "destination-id")
            assert (
                reported["destination_id"] if isinstance(reported, dict) else reported
            ) == target

            def import_once():
                return restore_archive(
                    role_dsn(dest_dsn, "bpim_import"),
                    dest_root,
                    bundle,
                    dest_key,
                    target,
                    dest_base,
                    **archive_arguments(identity, record),
                    authorities=AUTHORITIES,
                )

            # Network-isolate the actual first import: only the destination
            # PostgreSQL Unix socket is forwarded into the sandbox. Hold that
            # transaction at the provenance insert while B commits source work.
            with isolated_destination_socket(
                role_dsn(dest_dsn, "bpim_import")
            ) as isolated_dsn:
                isolated_env = {**env, "BPIM_IMPORT_DATABASE_URL": isolated_dsn}
                with ThreadPoolExecutor(max_workers=2) as pool:
                    with stop_import_commit(dest_dsn):
                        first = pool.submit(
                            restore_cli,
                            isolated_env,
                            bundle,
                            target,
                            dest_base,
                            identity,
                            record,
                            isolated=isolated,
                            writable=dest_root,
                        )
                        wait_import_pause(dest_dsn)
                        second = pool.submit(import_once)
                        source_worker.heartbeat(
                            other,
                            "during-restore",
                            fixture["other_task"]["id"],
                            other_grant,
                            3600,
                        )
                        with connect(database) as witness:
                            assert witness.execute(
                                "SELECT 1 FROM bpim_registry.workflow_request WHERE case_id = %s AND operation = 'heartbeat' AND request_id = 'during-restore'",
                                (other["id"],),
                            ).fetchone()
                    results = [first.result(timeout=60), second.result(timeout=60)]
            private_equal(results[0], results[1])
            restored = restore_cli(env, bundle, target, dest_base, identity, record)
            private_equal(restored, results[0])
            private_equal(
                restored,
                {
                    "id": case["id"],
                    "scope_id": identity["scope_id"],
                    "address": f"{dest_base}/scopes/{identity['scope_id']}/",
                    "generation": identity["generation"],
                    "cut": identity["cut"],
                    "destination_id": target,
                    "private_digest": record["resumable"]["digest"],
                    "state": "replay-only",
                },
            )
            assert_restored_inventory(dest_dsn, restored, identity, inventory)
            dest_storage = ArchiveStorage(dest_root)
            private_equal(
                dest_storage.blob_path(identity["scope_id"], registration["digest"])
                .read_bytes()
                .hex(),
                BINARY_EVIDENCE.hex(),
            )
            private_equal(
                dest_storage.blob_path(identity["scope_id"], fixture["withheld_digest"])
                .read_bytes()
                .hex(),
                fixture["withheld_bytes"].hex(),
            )
            before_replay = snapshot_database(dest_dsn)
            with connect(dest_dsn) as runtime:
                with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                    runtime.execute(
                        "INSERT INTO bpim_scopes.direct_revision VALUES (%s,%s,%s,%s,'{}'::jsonb)",
                        (
                            identity["scope_id"],
                            fixture["current"]["id"],
                            identity["generation"],
                            str(uuid4()),
                        ),
                    )
                runtime.rollback()
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    runtime.execute(
                        "UPDATE bpim_registry.casefile SET state = 'active' WHERE id = %s",
                        (restored["id"],),
                    )
                runtime.rollback()
            assert snapshot_database(dest_dsn) == before_replay
            original_worker_token = TOKENS["bob"]
            credentials = {name: f"restored-{uuid4().hex}" for name in TOKENS}
            with (
                destination_service(
                    dest_dsn, dest_base, dest_root, monkeypatch, credentials
                ) as creds,
                Client(dest_base, creds["alice"]) as owner,
                Client(dest_base, creds["bob"]) as worker,
                Client(dest_base, creds["dave"]) as human,
                Client(dest_base, creds["erin"]) as other_human,
                Client(dest_base, creds["carol"]) as outsider,
                Client(dest_base, original_worker_token) as source_credential,
            ):
                private_equal(read_pins(owner, restored, inventory[0]), expected_pins)
                read_workflow(owner, restored, fixture)
                assert (
                    len(
                        [
                            row
                            for row in inventory[0]["resource"]
                            if row["type"] == "bpim/process-definition"
                        ]
                    )
                    == 1
                )
                refused("resource-not-found", owner.open, other["id"], status=404)
                replay(owner, worker, human, restored, fixture)
                refused(
                    "unauthenticated",
                    source_credential.claim,
                    restored,
                    "lint-claim",
                    fixture["lint"],
                    3600,
                    status=401,
                )
                refused(
                    "resource-not-found",
                    outsider.claim,
                    restored,
                    "lint-claim",
                    fixture["lint"],
                    3600,
                    status=404,
                )
                refused(
                    "worker-required",
                    owner.claim,
                    restored,
                    "lint-claim",
                    fixture["lint"],
                    3600,
                    status=403,
                )
                refused(
                    "owner-required",
                    worker.put_revision,
                    restored,
                    "input-old",
                    fixture["historical"]["id"],
                    "input",
                    fixture["first_body"],
                    status=403,
                )
                refused(
                    "worker-required",
                    human.complete,
                    restored,
                    "lint-complete",
                    fixture["lint"]["id"],
                    fixture["lint_grant"],
                    fixture["lint_submission"],
                    status=403,
                )
                refused(
                    "approver-required",
                    decide,
                    worker,
                    restored,
                    "decide",
                    fixture["proposal"],
                    fixture["active_base"],
                    status=403,
                )
                refused(
                    "resource-not-found",
                    decide,
                    other_human,
                    restored,
                    "decide",
                    fixture["proposal"],
                    fixture["active_base"],
                    status=404,
                )
                refused(
                    "request-conflict",
                    decide,
                    human,
                    restored,
                    "decide",
                    fixture["proposal"],
                    fixture["active_base"],
                    "reject",
                )
                refused(
                    "request-conflict",
                    worker.claim,
                    restored,
                    "lint-claim",
                    fixture["lint"],
                    3599,
                )
                refused(
                    "request-conflict",
                    worker.complete,
                    restored,
                    "lint-complete",
                    fixture["lint"]["id"],
                    fixture["lint_grant"],
                    {**fixture["lint_submission"], "commit": "b" * 40},
                )
                refused(
                    "replay-only",
                    worker.claim,
                    restored,
                    "no-such-key",
                    fixture["first"]["steps"]["test"]["occurrence"],
                    60,
                )
                refused(
                    "replay-only",
                    worker.complete,
                    restored,
                    "unrecorded-completion-key",
                    fixture["lint"]["id"],
                    fixture["lint_grant"],
                    fixture["lint_submission"],
                )
                refused(
                    "resource-not-found",
                    worker.claim,
                    restored,
                    "lint-claim",
                    {**fixture["lint"], "scope": other["address"]},
                    3600,
                    status=404,
                )
                private_equal(
                    worker.claim(
                        restored,
                        "lint-claim",
                        {**fixture["lint"], "scope": case["address"]},
                        3600,
                    ),
                    fixture["lint_grant"],
                )
                refused(
                    "replay-only",
                    owner.put_revision,
                    restored,
                    "fresh-owner-effect",
                    "new",
                    "input",
                    {},
                )
                stale = {**restored, "generation": restored["generation"] + 1}
                refused(
                    "stale-generation",
                    worker.claim,
                    stale,
                    "lint-claim",
                    fixture["lint"],
                    3600,
                )
                refused(
                    "stale-generation",
                    decide,
                    human,
                    stale,
                    "decide",
                    fixture["proposal"],
                    fixture["active_base"],
                )
                old_grant_calls(worker, restored, fixture, "replay-only")
            assert snapshot_database(dest_dsn) == before_replay

            def verify():
                return verify_copy(
                    database,
                    dest_dsn,
                    source_root,
                    dest_root,
                    dest_key,
                    target,
                    identity,
                    record,
                )

            with pytest.raises(ArchiveError) as failure:
                verify()
            assert failure.value.code == "archive-integrity-required"
            private_equal(source_owner.archive_status(sealed), record)
            checked = source_owner.verify_archive(sealed, record)
            assert checked["integrity_verified"]
            # Independent verification must read the destination's actual bytes.
            # Restore the physical test file after deliberately hiding it.
            restored_blob = dest_storage.blob_path(
                identity["scope_id"], registration["digest"]
            )
            hidden = tmp_path / "hidden-destination-blob"
            restored_blob.rename(hidden)
            try:
                with pytest.raises(ArchiveError):
                    verify()
                private_equal(source_owner.archive_status(sealed), checked)
            finally:
                hidden.rename(restored_blob)
            proof = verify()
            private_equal(verify(), proof)
            cli_proof = operator_cli(
                operator_env(
                    BPIM_VERIFIER_DATABASE_URL=role_dsn(database, "bpim_verifier"),
                    BPIM_DESTINATION_VERIFIER_DATABASE_URL=role_dsn(
                        dest_dsn, "bpim_verifier"
                    ),
                    BPIM_ARCHIVE_ROOT=source_root,
                    BPIM_DESTINATION_ARCHIVE_ROOT=dest_root,
                    BPIM_ARCHIVE_KEY_FILE=dest_key,
                ),
                "verify-restore",
                "--destination-id",
                target,
                "--case-id",
                identity["case_id"],
                "--scope-id",
                identity["scope_id"],
                "--generation",
                str(identity["generation"]),
                "--cut",
                str(identity["cut"]),
                "--inspection-digest",
                record["inspection"]["digest"],
                "--private-digest",
                record["resumable"]["digest"],
            )
            private_equal(cli_proof, proof)
            assert proof["status"] == "verified" and proof["restore_verified"]
            private_equal(source_owner.archive_status(sealed), proof)
            private_equal(source_inventory(database, case), (identity, inventory))
            source_worker.heartbeat(
                other,
                "after-verification",
                fixture["other_task"]["id"],
                other_grant,
                3600,
            )

            # An interrupted activation is also transactional.
            activation_args = {
                "scope_id": identity["scope_id"],
                "private_digest": record["resumable"]["digest"],
            }
            before_activation = snapshot_database(dest_dsn)
            with (
                destination_service(
                    dest_dsn,
                    dest_base,
                    dest_root,
                    monkeypatch,
                    credentials,
                    fail_request="activate",
                ) as creds,
                Client(dest_base, creds["alice"]) as owner,
            ):
                refused(
                    "temporarily-unavailable",
                    owner.workflow,
                    restored,
                    "activate",
                    "activate",
                    status=503,
                    **activation_args,
                )
            assert snapshot_database(dest_dsn) == before_activation

            # Restart against the restored database, with its independently
            # configured principals and credentials. Replay stays read-only.
            with (
                destination_service(
                    dest_dsn, dest_base, dest_root, monkeypatch, credentials
                ) as creds,
                Client(dest_base, creds["alice"]) as owner,
                Client(dest_base, creds["bob"]) as worker,
                Client(dest_base, creds["dave"]) as human,
            ):
                replay(owner, worker, human, restored, fixture)
                # Source verification may add control metadata; scoped rows at C
                # and every original receipt must still match exactly.
                assert_restored_inventory(dest_dsn, restored, identity, inventory)
                activate_args = {
                    "scope_id": identity["scope_id"],
                    "private_digest": record["resumable"]["digest"],
                }
                refused(
                    "owner-required",
                    human.workflow,
                    restored,
                    "activate",
                    "activate",
                    status=403,
                    **activate_args,
                )
                refused(
                    "owner-required",
                    worker.workflow,
                    restored,
                    "activate",
                    "activate",
                    status=403,
                    **activate_args,
                )
                active = owner.workflow(
                    restored, "activate", "activate", **activate_args
                )
                assert (
                    active["state"] == "active"
                    and active["generation"] == restored["generation"] + 1
                )
                after_activation = snapshot_database(dest_dsn)
                private_equal(
                    owner.workflow(restored, "activate", "activate", **activate_args),
                    active,
                )
                assert snapshot_database(dest_dsn) == after_activation
                refused(
                    "request-conflict",
                    owner.workflow,
                    restored,
                    "activate",
                    "activate",
                    **{**activate_args, "private_digest": "0" * 64},
                )
                assert snapshot_database(dest_dsn) == after_activation
                private_equal(
                    owner.open(case["id"]),
                    {
                        key: active[key]
                        for key in ("id", "address", "generation", "state")
                    },
                )
                with connect(dest_dsn) as conn:
                    live = conn.execute(
                        "SELECT count(*) AS n FROM bpim_scopes.lease WHERE scope_id = %s",
                        (identity["scope_id"],),
                    ).fetchone()
                    assert live is not None and live["n"] == 0
                    activation = conn.execute(
                        "SELECT sequence, detail FROM bpim_scopes.journal WHERE scope_id = %s AND kind = 'activated'",
                        (identity["scope_id"],),
                    ).fetchall()
                    assert (
                        len(activation) == 1
                        and activation[0]["sequence"] == identity["cut"] + 1
                    )
                    assert activation[0]["detail"]["generation"] == active["generation"]
                before_stale = snapshot_database(dest_dsn)
                refused(
                    "stale-generation",
                    worker.claim,
                    restored,
                    "lint-claim",
                    fixture["lint"],
                    3600,
                )
                refused(
                    "stale-generation",
                    worker.complete,
                    restored,
                    "lint-complete",
                    fixture["lint"]["id"],
                    fixture["lint_grant"],
                    fixture["lint_submission"],
                )
                refused(
                    "stale-generation",
                    decide,
                    human,
                    restored,
                    "decide",
                    fixture["proposal"],
                    fixture["active_base"],
                )
                old_grant_calls(worker, restored, fixture, "stale-generation")
                old_grant_calls(worker, active, fixture, "stale-acquisition")
                refused(
                    "stale-acquisition",
                    worker.complete,
                    active,
                    "lint-complete",
                    fixture["lint"]["id"],
                    fixture["lint_grant"],
                    fixture["lint_submission"],
                )
                assert snapshot_database(dest_dsn) == before_stale
                first, second = fixture["first"], fixture["second"]
                ready = worker.ready(active)["ready"]
                for pin in (
                    first["steps"]["test"]["occurrence"],
                    second["steps"]["lint"]["occurrence"],
                    second["steps"]["test"]["occurrence"],
                ):
                    assert pin in ready
                for pin in (
                    fixture["lint"],
                    first["steps"]["report"]["occurrence"],
                    second["steps"]["report"]["occurrence"],
                ):
                    assert pin not in ready
                refused(
                    "not-ready", worker.claim, active, "completed", fixture["lint"], 60
                )
                assert any(
                    item["case"]["id"] == case["id"] for item in worker.candidates()
                )
                reacquired = worker.claim(active, "new-claim", fixture["held"], 3600)
                assert reacquired["attempt"] != fixture["held_grant"]["attempt"]
                refused(
                    "stale-acquisition",
                    worker.complete,
                    active,
                    "old-token",
                    fixture["held"]["id"],
                    fixture["held_grant"],
                    submission([fixture["historical"]]),
                )
                completed = worker.complete(
                    active,
                    "new-complete",
                    fixture["held"]["id"],
                    reacquired,
                    submission([fixture["historical"]]),
                )
                private_equal(
                    owner.show(active, completed["outcome"])["body"]["attempt"],
                    reacquired["attempt"],
                )
                private_equal(
                    owner.show(active, second["run"]),
                    source_owner.show(sealed, second["run"]),
                )
            with pytest.raises(ArchiveError):
                verify()
            private_equal(source_owner.archive_status(sealed), proof)
            private_equal(source_inventory(database, case), (identity, inventory))
            assert source_owner.open(case["id"])["state"] == "sealed"
            other_done = source_worker.complete(
                other,
                "done",
                fixture["other_task"]["id"],
                other_grant,
                submission([fixture["other_input"]]),
            )
            assert (
                source_owner.show(other, other_done["outcome"])["body"]["verdict"]
                == "passed"
            )


def test_invalid_restore_is_atomic(database, tmp_path, monkeypatch):  # noqa: F811
    key = key_config(tmp_path, monkeypatch)
    source_root = Path(os.environ["BPIM_ARCHIVE_ROOT"])
    monkeypatch.setenv("BPIM_HUMANS", '["dave"]')
    base = origin()
    with (
        service(database, base),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as worker,
        Client(base, TOKENS["dave"]) as human,
    ):
        fixture = populate_archive(owner, worker, human, database)
        second_completion(worker, fixture)
        case = fixture["case"]
        sealed = owner.seal_case(
            owner.close_case(case, "close", "archive source"), "seal"
        )
        identity, inventory = source_inventory(database, case)
        other_before = source_inventory(database, fixture["other"])
        record = owner.export_archive(sealed)
        checked = owner.verify_archive(sealed, record)
        bundle = ArchiveStorage(source_root).bundle_path(record["locator"])
        payload = read_private_package(
            bundle / "inspection",
            bundle / "private" / "resume.fernet",
            key,
            expected_identity=identity,
            expected_inspection_digest=record["inspection"]["digest"],
            expected_private_digest=record["resumable"]["digest"],
        )

        def copy_bundle(label):
            target = tmp_path / label
            shutil.copytree(bundle, target)
            return target

        # An authenticated, correctly serialized forgery must reach relational
        # validation even though its original complete workflow receipt remains.
        forged_packages = []
        for omission in (True, False):
            changed = deepcopy(payload)
            if omission:
                changed["tables"]["completion"] = []
                changed["row_json"]["completion"] = []
            else:
                changed["tables"]["completion"][0]["result"] = {"inconsistent": True}
                with connect(database) as conn:
                    row = conn.execute(
                        "SELECT %s::jsonb::text AS row",
                        (json.dumps(changed["tables"]["completion"][0]),),
                    ).fetchone()
                assert row is not None
                changed["row_json"]["completion"] = [row["row"]]
            private_equal(
                changed["tables"]["workflow_request"],
                payload["tables"]["workflow_request"],
            )
            forged = copy_bundle(
                "omitted-completion" if omission else "inconsistent-completion"
            )
            ciphertext = encrypt_payload(changed, load_cipher(key))
            (forged / "private" / "resume.fernet").write_bytes(ciphertext)
            forged_packages.append((forged, sha256(ciphertext)))
        missing = copy_bundle("missing-public-evidence")
        (
            missing / "inspection" / f"blob-{fixture['registration']['digest']}.bin"
        ).unlink()
        no_private = copy_bundle("missing-private-package")
        (no_private / "private" / "resume.fernet").unlink()
        wrong_key = key.parent / "wrong.key"
        wrong_key.write_bytes(Fernet.generate_key())
        wrong_key.chmod(0o600)

        with destination_database(tmp_path) as (dest_dsn, dest_root):
            dest_key = destination_key(tmp_path, key)
            dest_base = origin()
            import_dsn = role_dsn(dest_dsn, "bpim_import")
            target = destination_id(import_dsn)
            args = {
                "dsn": import_dsn,
                "root": dest_root,
                "bundle": bundle,
                "key_file": dest_key,
                "destination_id": target,
                "destination_origin": dest_base,
                "authorities": AUTHORITIES,
                **archive_arguments(identity, record),
            }
            before = snapshot_database(dest_dsn)
            with connect(import_dsn) as importer:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    importer.execute(
                        "INSERT INTO bpim_scopes.scope VALUES ('unsanctioned')"
                    )
                importer.rollback()
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    importer.execute(
                        "ALTER TABLE bpim_scopes.journal DISABLE TRIGGER USER"
                    )
                importer.rollback()
            with connect(database) as runtime:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    runtime.execute(
                        "SELECT bpim_registry.record_restore_verification(%s,%s,%s,%s,%s,%s,%s,%s)",
                        (
                            identity["case_id"],
                            identity["scope_id"],
                            identity["generation"],
                            identity["cut"],
                            record["inspection"]["digest"],
                            record["resumable"]["digest"],
                            target,
                            "0" * 64,
                        ),
                    )
                runtime.rollback()
            with connect(role_dsn(database, "bpim_verifier")) as verifier:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    verifier.execute(
                        "UPDATE bpim_registry.archive_catalog SET restore_verified = true WHERE case_id = %s",
                        (case["id"],),
                    )
                verifier.rollback()
            assert snapshot_database(dest_dsn) == before
            private_equal(owner.archive_status(sealed), checked)
            # Even explicitly selecting the occupied source installation cannot
            # replace its case, scope or existing factory receipt.
            occupied = snapshot_database(database)
            with pytest.raises(ArchiveError):
                restore_archive(
                    **{
                        **args,
                        "dsn": role_dsn(database, "bpim_import"),
                        "destination_id": destination_id(
                            role_dsn(database, "bpim_import")
                        ),
                    }
                )
            assert snapshot_database(database) == occupied
            credentials = {
                name: f"restored-{uuid4().hex}" for name in (*TOKENS, "erin")
            }
            with (
                destination_service(
                    dest_dsn, dest_base, dest_root, monkeypatch, credentials
                ) as creds,
                Client(dest_base, creds["alice"]) as dest_owner,
                Client(dest_base, creds["bob"]) as dest_worker,
            ):
                for change, expected_code in [
                    ({"bundle": missing}, None),
                    ({"bundle": no_private}, None),
                    ({"dsn": dest_dsn}, "restore-operator-required"),
                    ({"key_file": wrong_key}, "private-authentication"),
                    (
                        {
                            "destination_id": destination_id(
                                role_dsn(database, "bpim_import")
                            )
                        },
                        None,
                    ),
                    ({"authorities": {**AUTHORITIES, "workers": ["carol"]}}, None),
                    *[
                        (
                            {"bundle": path, "private_digest": digest},
                            "completion-inventory",
                        )
                        for path, digest in forged_packages
                    ],
                    ({"fail_stage": "precommit"}, "temporarily-unavailable"),
                ]:
                    with pytest.raises(ArchiveError) as failure:
                        restore_archive(**{**args, **change})
                    if expected_code:
                        assert failure.value.code == expected_code
                    assert snapshot_database(dest_dsn) == before
                    assert dest_owner.list() == []
                    assert dest_worker.candidates() == []
                    refused(
                        "resource-not-found", dest_owner.open, case["id"], status=404
                    )
                    with pytest.raises(ArchiveError):
                        verify_copy(
                            database,
                            dest_dsn,
                            source_root,
                            dest_root,
                            dest_key,
                            target,
                            identity,
                            record,
                        )
                    private_equal(owner.archive_status(sealed), checked)
                    assert not checked.get("restore_verified", False)
                    private_equal(
                        source_inventory(database, case), (identity, inventory)
                    )
                    private_equal(
                        source_inventory(database, fixture["other"]), other_before
                    )
                # Retry after a rolled-back attempt, simulate a lost postcommit
                # response and retry again with the exact immutable package.
                with pytest.raises(ArchiveError) as lost:
                    restore_archive(**args, fail_stage="postcommit")
                assert lost.value.code == "temporarily-unavailable"
                committed = snapshot_database(dest_dsn)
                restored = restore_archive(**args)
                assert snapshot_database(dest_dsn) == committed
                assert (
                    restored["id"] == case["id"] and restored["state"] == "replay-only"
                )
                # Valid encryption of the same plaintext creates a different
                # authenticated archive digest. It cannot replace the first one.
                changed_bundle = copy_bundle("changed-ciphertext")
                ciphertext = encrypt_payload(payload, load_cipher(dest_key))
                changed_digest = sha256(ciphertext)
                assert changed_digest != args["private_digest"]
                (changed_bundle / "private" / "resume.fernet").write_bytes(ciphertext)
                with pytest.raises(ArchiveError):
                    restore_archive(
                        **{
                            **args,
                            "bundle": changed_bundle,
                            "private_digest": changed_digest,
                        }
                    )
                assert snapshot_database(dest_dsn) == committed
                private_equal(restore_archive(**args), restored)
                assert_restored_inventory(dest_dsn, restored, identity, inventory)
                private_equal(owner.archive_status(sealed), checked)
                private_equal(source_inventory(database, case), (identity, inventory))
                private_equal(
                    source_inventory(database, fixture["other"]), other_before
                )
                verified = verify_copy(
                    database,
                    dest_dsn,
                    source_root,
                    dest_root,
                    dest_key,
                    target,
                    identity,
                    record,
                )
                assert verified["restore_verified"] and verified["status"] == "verified"
                private_equal(owner.archive_status(sealed), verified)
                private_equal(source_inventory(database, case), (identity, inventory))
