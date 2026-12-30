"""Lifecycle and raw PostgreSQL fence regressions."""

import base64
import hashlib
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from time import monotonic, sleep
from uuid import uuid4

import httpx
import psycopg
import pytest
from psycopg.types.json import Jsonb
from test_integration import (  # noqa: F401  # noqa: F401
    GATES,
    TOKENS,
    arrangement,
    configure,
    connect,
    counts,
    database,
    humans,
    origin,
    refused,
    scope_id,
    service,
    setup_case,
    state,
    submission,
)

from bpim.client import Client


def close(owner, case, key="close"):
    return owner.workflow(
        case, "close", key, scope_id=scope_id(case), decision="finished"
    )


def seal(owner, case, key="seal"):
    return owner.workflow(case, "seal", key, scope_id=scope_id(case))


def cut_state(dsn, case):
    scope = scope_id(case)
    with connect(dsn) as conn:
        return {
            "case": conn.execute(
                "SELECT * FROM bpim_registry.casefile WHERE id = %s", (case["id"],)
            ).fetchone(),
            "journal": conn.execute(
                "SELECT * FROM bpim_scopes.journal WHERE scope_id = %s ORDER BY sequence",
                (scope,),
            ).fetchall(),
            "heads": conn.execute(
                "SELECT id, rev FROM bpim_scopes.resource WHERE scope_id = %s ORDER BY id",
                (scope,),
            ).fetchall(),
            "counts": counts(dsn, case),
            "historical": state(dsn, case),
            "additional": conn.execute(
                """
                SELECT 'counter' AS relation, md5(t::text) AS fingerprint FROM bpim_scopes.scope_counter t WHERE scope_id = %s
                UNION ALL SELECT 'direct', md5(t::text) FROM bpim_scopes.direct_revision t WHERE scope_id = %s
                UNION ALL SELECT 'blob', md5(t::text) FROM bpim_scopes.blob t WHERE scope_id = %s
                UNION ALL SELECT 'lifecycle', md5(t::text) FROM bpim_registry.lifecycle_request t WHERE case_id = %s
                ORDER BY relation, fingerprint
                """,
                (scope, scope, scope, case["id"]),
            ).fetchall(),
            "ledger": conn.execute(
                "SELECT * FROM bpim_registry.migration ORDER BY version"
            ).fetchall(),
        }


def direct_append(conn, case, pin, rev):
    conn.execute(
        "INSERT INTO bpim_scopes.direct_revision VALUES (%s, %s, %s, %s, %s)",
        (scope_id(case), pin["id"], case["generation"], rev, Jsonb({"commit": rev})),
    )


def wait_for_lock(dsn, query, timeout=5):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        with connect(dsn) as conn:
            if conn.execute(
                "SELECT 1 FROM pg_stat_activity WHERE usename = 'bpim_app' AND wait_event_type = 'Lock' AND query LIKE %s",
                (query,),
            ).fetchone():
                return
        sleep(0.03)
    pytest.fail("Contender did not reach expected database lock")


@contextmanager
def stop_lifecycle_commit(dsn):
    # Test-only arrangement trigger suspends the actual HTTP transaction after
    # transition updated the authoritative case and before the receipt commits.
    with arrangement(dsn) as conn:
        conn.execute("""
            CREATE FUNCTION bpim_registry.test_pause() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_advisory_xact_lock(884421); RETURN NEW; END $$;
            CREATE TRIGGER pause_commit BEFORE INSERT ON bpim_registry.lifecycle_request
            FOR EACH ROW EXECUTE FUNCTION bpim_registry.test_pause();
        """)
    with arrangement(dsn) as barrier:
        barrier.execute("SELECT pg_advisory_xact_lock(884421)")
        try:
            yield
        finally:
            barrier.rollback()
    with arrangement(dsn) as conn:
        conn.execute(
            "DROP TRIGGER pause_commit ON bpim_registry.lifecycle_request; DROP FUNCTION bpim_registry.test_pause()"
        )


@contextmanager
def stop_completion_commit(dsn):
    with arrangement(dsn) as conn:
        conn.execute("""
            CREATE FUNCTION bpim_registry.test_pause_completion() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_advisory_xact_lock(884422); RETURN NEW; END $$;
            CREATE TRIGGER pause_completion BEFORE INSERT ON bpim_registry.workflow_request
            FOR EACH ROW WHEN (NEW.operation = 'complete') EXECUTE FUNCTION bpim_registry.test_pause_completion();
        """)
    with arrangement(dsn) as barrier:
        barrier.execute("SELECT pg_advisory_xact_lock(884422)")
        try:
            yield
        finally:
            barrier.rollback()
    with arrangement(dsn) as conn:
        conn.execute(
            "DROP TRIGGER pause_completion ON bpim_registry.workflow_request; DROP FUNCTION bpim_registry.test_pause_completion()"
        )


@pytest.mark.parametrize("writer_first", [True, False])
def test_completion_seal_race(database, writer_first):  # noqa: F811
    base = origin()
    with (
        service(database, base),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as bob,
    ):
        case, plan, _, _ = setup_case(owner)
        task = owner.create_occurrence(case, "task", "task", plan, [], [])
        grant = bob.claim(case, "claim", task, 60)
        close(owner, case)
        prior = cut_state(database, case)
        ack = None
        with ThreadPoolExecutor(max_workers=2) as pool:
            if writer_first:
                with stop_completion_commit(database):
                    writer = pool.submit(
                        bob.complete, case, "complete", task["id"], grant, submission()
                    )
                    wait_for_lock(
                        database, "INSERT INTO bpim_registry.workflow_request%"
                    )
                    pending = pool.submit(seal, owner, case)
                    wait_for_lock(database, "SELECT * FROM bpim_registry.lock_case(%")
                ack = writer.result(timeout=5)
                assert owner.show(case, ack["outcome"])["body"]["verdict"] == "passed"
                with connect(database) as conn:
                    receipt = conn.execute(
                        "SELECT result FROM bpim_registry.workflow_request WHERE case_id = %s AND operation = 'complete'",
                        (case["id"],),
                    ).fetchone()
                    assert receipt is not None and receipt["result"] == ack
            else:
                with stop_lifecycle_commit(database):
                    pending = pool.submit(seal, owner, case)
                    wait_for_lock(database, "SELECT bpim_registry.transition(%")
                    writer = pool.submit(
                        refused,
                        "case-immutable",
                        bob.complete,
                        case,
                        "complete",
                        task["id"],
                        grant,
                        submission(),
                    )
                    wait_for_lock(database, "SELECT * FROM bpim_registry.lock_case(%")
                writer.result(timeout=5)
            sealed = pending.result(timeout=5)
        current = cut_state(database, case)
        assert current["journal"][-1]["sequence"] == sealed["cut"]
        if writer_first:
            assert current["counts"]["receipts"] == prior["counts"]["receipts"] + 1
            assert current["counts"]["leases"] == 0
            assert ack is not None and ack["occurrence"] in current["heads"]
            assert any(
                frame["kind"] == "completion:insert"
                and frame["detail"]["pins"]["outcome"] == ack["outcome"]
                for frame in current["journal"]
            )
            assert any(
                frame["kind"] == "workflow_request:insert"
                and frame["detail"].get("request_id") == "complete"
                for frame in current["journal"]
            )
        else:
            assert current["counts"] == prior["counts"]
            assert current["heads"] == prior["heads"]
            assert [
                row for row in current["historical"] if row["relation"] != "case"
            ] == [row for row in prior["historical"] if row["relation"] != "case"]
            assert current["journal"][:-1] == prior["journal"]
        refused(
            "case-immutable",
            bob.complete,
            case,
            "complete",
            task["id"],
            grant,
            submission(),
        )
        assert cut_state(database, case) == current


def test_candidate_snapshot_during_close(database):  # noqa: F811
    base = origin()
    with (
        service(database, base),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as bob,
    ):
        case, plan, _, _ = setup_case(owner)
        task = owner.create_occurrence(case, "a", "a", plan, [], [])
        other = owner.create("other", "Other case")
        owner.grant_worker(other, "bob", "bob")
        plan_b = owner.put_revision(other, "plan", "plan", "plan", {})
        task_b = owner.create_occurrence(other, "b", "b", plan_b, [], [])
        saved = next(
            item for item in bob.candidates() if item["case"]["id"] == case["id"]
        )
        assert saved["ready"] == [task]
        with ThreadPoolExecutor(max_workers=2) as pool:
            with stop_lifecycle_commit(database):
                pending = pool.submit(close, owner, case)
                wait_for_lock(database, "SELECT bpim_registry.transition(%")
                response = pool.submit(bob.candidates).result(timeout=3)
                observed = next(
                    item for item in response if item["case"]["id"] == other["id"]
                )
                assert observed["case"]["generation"] == other["generation"]
                assert observed["ready"] == [task_b]
                grant = bob.claim(observed["case"], "b-claim", observed["ready"][0], 60)
                ack = bob.complete(
                    other, "b-complete", task_b["id"], grant, submission()
                )
                with connect(database) as conn:
                    assert conn.execute(
                        "SELECT 1 FROM bpim_scopes.completion WHERE scope_id = %s AND attempt_id = %s",
                        (scope_id(other), grant["attempt"]["id"]),
                    ).fetchone()
                assert owner.show(other, ack["outcome"])["body"]["verdict"] == "passed"
            assert pending.result(timeout=5)["state"] == "closed"
        before = cut_state(database, case)
        refused("case-immutable", bob.claim, saved["case"], "stale-candidate", task, 60)
        assert cut_state(database, case) == before


@pytest.mark.parametrize("writer_first", [True, False])
def test_direct_revision_seal_race(database, writer_first):  # noqa: F811
    base = origin()
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        case, _, input_pin, _ = setup_case(owner)
        before_generation_test = cut_state(database, case)
        with connect(database) as conn:
            role = conn.execute("SELECT current_user AS role").fetchone()
            assert role is not None and role["role"] == "bpim_app"
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(
                    "UPDATE bpim_registry.casefile SET generation = 2 WHERE id = %s",
                    (case["id"],),
                )
            conn.rollback()
        assert cut_state(database, case) == before_generation_test
        with connect(database) as conn:
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                direct_append(conn, {**case, "generation": 2}, input_pin, str(uuid4()))
            conn.rollback()
            active_rev = str(uuid4())
            direct_append(conn, case, input_pin, active_rev)
        assert owner.show(case, {"id": input_pin["id"], "rev": active_rev})["body"] == {
            "commit": active_rev
        }
        close(owner, case)
        prior = cut_state(database, case)
        rev = str(uuid4())
        with ThreadPoolExecutor(max_workers=2) as pool:
            if writer_first:
                with connect(database) as writer:
                    direct_append(writer, case, input_pin, rev)
                    pending = pool.submit(seal, owner, case)
                    wait_for_lock(database, "SELECT * FROM bpim_registry.lock_case(%")
                result = pending.result(timeout=5)
                assert owner.show(case, {"id": input_pin["id"], "rev": rev})[
                    "body"
                ] == {"commit": rev}
            else:

                def write_contender():
                    with connect(database) as conn:
                        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                            direct_append(conn, case, input_pin, rev)
                        conn.rollback()

                with stop_lifecycle_commit(database):
                    pending = pool.submit(seal, owner, case)
                    wait_for_lock(database, "SELECT bpim_registry.transition(%")
                    writer = pool.submit(write_contender)
                    wait_for_lock(database, "INSERT INTO bpim_scopes.direct_revision%")
                result = pending.result(timeout=5)
                writer.result(timeout=5)
                assert (
                    owner.show(case, {"id": input_pin["id"]})["id"]["rev"] == active_rev
                )
        before = cut_state(database, case)
        assert before["journal"][-1]["sequence"] == result["cut"]
        if writer_first:
            assert {"id": input_pin["id"], "rev": rev} in before["heads"]
            assert any(
                frame["detail"].get("rev") == rev
                and frame["detail"].get("previous_rev") == active_rev
                for frame in before["journal"]
            )
        else:
            assert before["counts"] == prior["counts"]
            assert before["heads"] == prior["heads"]
            assert before["journal"][:-1] == prior["journal"]
            assert [
                row for row in before["historical"] if row["relation"] != "case"
            ] == [row for row in prior["historical"] if row["relation"] != "case"]
            assert [
                row for row in before["additional"] if row["relation"] == "direct"
            ] == [row for row in prior["additional"] if row["relation"] == "direct"]
        assert seal(owner, case) == result
        assert cut_state(database, case) == before
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        assert seal(owner, case) == result
        assert cut_state(database, case) == before


def test_seal_reply_loss_and_concurrent_replay(database, humans):  # noqa: F811
    base = origin()
    with (
        service(database, base),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["dave"]) as human,
        Client(base, TOKENS["erin"]) as outsider,
    ):
        case, plan, _, _ = setup_case(owner)
        owner.create_occurrence(case, "task", "task", plan, [], [])
        configure(owner, case, "policy", GATES, plan)
        assert human.open(case["id"]) == case
        refused("owner-required", close, human, case, status=403)
        refused("owner-required", seal, human, case, status=403)
        # Erin has a distinct gate and likewise cannot close the case.
        refused("owner-required", close, outsider, case, status=403)
        other = owner.create("other", "Other case")
        refused("resource-not-found", close, human, other, status=404)
        close(owner, case)
        body = json.dumps(
            {"generation": case["generation"], "scope_id": scope_id(case)}
        ).encode()
        port = int(base.rsplit(":", 1)[1])
        request = (
            f"POST /bpim/v1/casefiles/{case['id']}/workflow/seal HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\nAuthorization: Bearer {TOKENS['alice']}\r\n"
            f"Idempotency-Key: lost-reply\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode() + body
        with ThreadPoolExecutor(max_workers=2) as pool:
            with stop_lifecycle_commit(database):
                with socket.create_connection(("127.0.0.1", port), timeout=3) as wire:
                    wire.sendall(request)
                    wait_for_lock(database, "SELECT bpim_registry.transition(%")
                    # Disconnect before the server can commit or return the acknowledgment.
                contender = pool.submit(seal, owner, case, "lost-reply")
                wait_for_lock(database, "SELECT * FROM bpim_registry.lock_case(%")
            recovered = contender.result(timeout=5)
        assert recovered["state"] == "sealed"
        before = cut_state(database, case)
        assert seal(owner, case, "lost-reply") == recovered
        refused(
            "request-conflict",
            owner.workflow,
            case,
            "seal",
            "lost-reply",
            scope_id=scope_id(other),
        )
        refused("invalid-case-state", seal, owner, case, "different-key")
        assert cut_state(database, case) == before
        assert human.open(case["id"])["state"] == "sealed"


def test_seal_admission_negative_inventory(database):  # noqa: F811
    base = origin()
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        data = b"missing-until-registered"
        digest = hashlib.sha256(data).hexdigest()
        info = {"digest": digest, "length": len(data)}
        case = owner.create("missing", "Missing evidence")
        owner.put_revision(
            case, "attachment", "attachment", "input", {"data": {"$blob": info}}
        )
        close(owner, case)
        before = cut_state(database, case)
        refused("missing-blob", seal, owner, case)
        assert cut_state(database, case) == before
        owner.workflow(
            case,
            "register-blob",
            "register",
            **info,
            base64=base64.b64encode(data).decode(),
        )
        assert seal(owner, case)["state"] == "sealed"

        mismatch = owner.create("mismatch", "Mismatched evidence")
        owner.workflow(
            mismatch,
            "register-blob",
            "register",
            **info,
            base64=base64.b64encode(data).decode(),
        )
        owner.put_revision(
            mismatch,
            "attachment",
            "attachment",
            "input",
            {"data": {"$blob": {**info, "length": len(data) + 1}}},
        )
        close(owner, mismatch)
        before = cut_state(database, mismatch)
        refused("missing-blob", seal, owner, mismatch)
        assert cut_state(database, mismatch) == before

        oversized = owner.create("large", "Large aggregate")
        payload = b"x" * (4 * 1024 * 1024 + 1)
        refused(
            "blob-size-limit",
            owner.workflow,
            oversized,
            "register-blob",
            "too-large",
            digest=hashlib.sha256(payload).hexdigest(),
            length=len(payload),
            base64=base64.b64encode(payload).decode(),
            status=413,
        )
        for index in range(4):
            owner.put_revision(
                oversized,
                f"large-{index}",
                f"large-{index}",
                "input",
                {"data": "x" * 100_000},
            )
        close(owner, oversized)
        before = cut_state(database, oversized)
        refused("archive-size-limit", seal, owner, oversized)
        assert cut_state(database, oversized) == before


def test_sealed_sql_write_surfaces(database):  # noqa: F811
    base = origin()
    with (
        service(database, base),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as bob,
    ):
        case, plan, input_pin, _ = setup_case(owner)
        task = owner.create_occurrence(case, "task", "task", plan, [], [])
        grant = bob.claim(case, "claim", task, 60)
        finished = owner.create_occurrence(case, "finished", "finished", plan, [], [])
        finished_grant = bob.claim(case, "finished-claim", finished, 60)
        bob.complete(
            case, "finished-completion", finished["id"], finished_grant, submission()
        )
        close(owner, case)
        seal(owner, case)
        before = cut_state(database, case)
        scope = scope_id(case)
        statements = [
            lambda conn: conn.execute(
                "INSERT INTO bpim_scopes.resource_revision VALUES (%s, %s, %s, 'bpim/input', '{}'::jsonb)",
                (scope, input_pin["id"], str(uuid4())),
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_scopes.resource SET body = '{}' WHERE scope_id = %s AND id = %s",
                (scope, input_pin["id"]),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_scopes.resource_revision WHERE scope_id = %s AND id = %s",
                (scope, input_pin["id"]),
            ),
            lambda conn: conn.execute(
                "SELECT bpim_scopes.append_resource(%s, 1, %s, %s, 'bpim/input', '{}'::jsonb)",
                (scope, input_pin["id"], str(uuid4())),
            ),
            lambda conn: conn.execute(
                "INSERT INTO bpim_scopes.lease VALUES (%s, %s, 1, 'bob', %s, %s, clock_timestamp() + interval '1 minute')",
                (
                    scope,
                    finished["id"],
                    finished_grant["attempt"]["id"],
                    hashlib.sha256(finished_grant["token"].encode()).hexdigest(),
                ),
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_scopes.lease SET deadline = deadline + interval '1 second' WHERE scope_id = %s",
                (scope,),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_scopes.lease WHERE scope_id = %s", (scope,)
            ),
            lambda conn: conn.execute(
                "INSERT INTO bpim_scopes.completion VALUES (%s, 1, %s, %s, 'bob', %s, %s, '{}'::jsonb)",
                (
                    scope,
                    grant["attempt"]["id"],
                    task["id"],
                    hashlib.sha256(grant["token"].encode()).hexdigest(),
                    Jsonb(submission()),
                ),
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_scopes.completion SET result = '{}' WHERE scope_id = %s",
                (scope,),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_scopes.completion WHERE scope_id = %s", (scope,)
            ),
            lambda conn: conn.execute(
                "INSERT INTO bpim_registry.worker VALUES (%s, 'dave')", (case["id"],)
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_registry.worker SET principal = 'dave' WHERE case_id = %s AND principal = 'bob'",
                (case["id"],),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_registry.worker WHERE case_id = %s", (case["id"],)
            ),
            lambda conn: conn.execute(
                "INSERT INTO bpim_registry.workflow_request VALUES (%s, 1, 'bob', 'complete', 'raw', '{}'::jsonb, '{}'::jsonb)",
                (case["id"],),
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_registry.workflow_request SET result = '{}' WHERE case_id = %s",
                (case["id"],),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_registry.workflow_request WHERE case_id = %s",
                (case["id"],),
            ),
            lambda conn: conn.execute(
                "INSERT INTO bpim_registry.create_request VALUES ('alice', 'raw', '{}'::jsonb, %s)",
                (case["id"],),
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_registry.create_request SET parameters = '{}' WHERE case_id = %s",
                (case["id"],),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_registry.create_request WHERE case_id = %s",
                (case["id"],),
            ),
            lambda conn: conn.execute(
                "INSERT INTO bpim_scopes.blob VALUES (%s, encode(sha256('abc'::bytea),'hex'), 3, 'abc'::bytea)",
                (scope,),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_scopes.journal WHERE scope_id = %s", (scope,)
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_scopes.scope_counter SET sequence = 0 WHERE scope_id = %s",
                (scope,),
            ),
            lambda conn: conn.execute(
                "DELETE FROM bpim_scopes.scope WHERE id = %s", (scope,)
            ),
            lambda conn: conn.execute(
                "UPDATE bpim_registry.casefile SET state = 'active' WHERE id = %s",
                (case["id"],),
            ),
            lambda conn: conn.execute("TRUNCATE bpim_scopes.journal", ()),
        ]
        for statement in statements:
            with connect(database) as conn:
                with pytest.raises(
                    (
                        psycopg.errors.InsufficientPrivilege,
                        psycopg.errors.ObjectNotInPrerequisiteState,
                    )
                ):
                    statement(conn)
                conn.rollback()
            assert cut_state(database, case) == before


def test_lifecycle_evidence_and_tombstone(database):  # noqa: F811
    base = origin()
    with (
        service(database, base, fail_request="interrupted"),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as bob,
    ):
        case, _, input_pin, _ = setup_case(owner)
        original = owner.show(case, input_pin)
        refused("invalid-case-state", seal, owner, case)
        refused("owner-required", close, bob, case, status=403)
        refused("stale-generation", close, owner, {**case, "generation": 2})
        refused(
            "stale-head",
            owner.workflow,
            case,
            "tombstone",
            "bad",
            id=input_pin["id"],
            expected_head="old",
        )
        retired = owner.workflow(
            case,
            "tombstone",
            "retire-input",
            id=input_pin["id"],
            expected_head=input_pin["rev"],
        )
        assert owner.show(case, retired)["type"] == "bpim/tombstone"
        assert owner.show(case, input_pin) == original
        refused(
            "resource-conflict",
            owner.put_revision,
            case,
            "resurrect",
            input_pin["id"],
            "input",
            {},
        )
        payload = b"\x00binary\xff"
        digest = hashlib.sha256(payload).hexdigest()
        data = {
            "digest": digest,
            "length": len(payload),
            "base64": base64.b64encode(payload).decode(),
        }
        refused(
            "blob-mismatch",
            owner.workflow,
            case,
            "register-blob",
            "bad-blob",
            **{**data, "length": 4},
            status=400,
        )
        ref = owner.workflow(case, "register-blob", "blob", **data)
        owner.put_revision(
            case, "attachment", "attachment", "input", {"attachment": ref}
        )
        before = cut_state(database, case)
        refused(
            "temporarily-unavailable", close, owner, case, "interrupted", status=503
        )
        assert cut_state(database, case) == before
        closed = close(owner, case)
        assert closed["state"] == "closed"
        before = cut_state(database, case)
        refused("temporarily-unavailable", seal, owner, case, "interrupted", status=503)
        assert cut_state(database, case) == before
        sealed = seal(owner, case)
        assert sealed["cut"] == cut_state(database, case)["journal"][-1]["sequence"]
        assert seal(owner, case) == sealed
        refused(
            "request-conflict",
            owner.workflow,
            case,
            "close",
            "close",
            scope_id=scope_id(case),
            decision="changed",
        )
        assert owner.open(case["id"])["state"] == "sealed"
        with pytest.raises(httpx.HTTPStatusError):
            bob.claim(case, "sealed-claim", input_pin, 30)
