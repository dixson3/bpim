"""Workflow integration through the installed service and public HTTP client."""

import socket
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import httpx
import psycopg
import pytest
from psycopg.rows import DictRow, dict_row
from test_integration import (
    TOKENS,
    arrangement,
    cli,
    database,  # noqa: F401
    headers,
    install_predecessor,
    migration_snapshot,
    predecessor_database,  # noqa: F401
    service,
)

from bpim.client import Client


def origin():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{sock.getsockname()[1]}"


def connect(dsn):
    return psycopg.Connection[DictRow].connect(dsn, row_factory=dict_row)


def scope_id(case):
    return case["address"].rstrip("/").rsplit("/", 1)[1]


def lease_row(dsn, case, task):
    with connect(dsn) as conn:
        return conn.execute(
            "SELECT generation, worker, attempt_id, deadline FROM bpim_scopes.lease "
            "WHERE scope_id = %s AND occurrence_id = %s",
            (scope_id(case), task),
        ).fetchone()


def lease(dsn, case, task):
    row = lease_row(dsn, case, task)
    assert row is not None
    return row


def database_now(conn):
    row = conn.execute("SELECT clock_timestamp() AS now").fetchone()
    assert row is not None
    return row["now"]


def attempts(dsn, case):
    with connect(dsn) as conn:
        return conn.execute(
            "SELECT id, rev, body FROM bpim_scopes.resource "
            "WHERE scope_id = %s AND type = 'bpim/attempt' ORDER BY id",
            (scope_id(case),),
        ).fetchall()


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


def wire_call(base, principal, case, operation, key, arguments):
    return httpx.post(
        f"{base}/bpim/v1/casefiles/{case['id']}/workflow/{operation}",
        headers={**headers(principal), "Idempotency-Key": key},
        json={**arguments, "generation": case["generation"]},
        timeout=10,
    )


def test_workflow_claims(database):  # noqa: F811
    base = origin()
    with (
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as bob,
        Client(base, TOKENS["carol"]) as carol,
        Client(base, TOKENS["dave"]) as stranger,
    ):
        with service(database, base, fail_request="fail-claim"):
            case, plan, input_ref, guidance = setup_case(owner)
            foreign = stranger.create("foreign", "Foreign case")
            other_plan = stranger.put_revision(
                foreign, "plan", "plan", "plan", {"foreign": True}
            )
            assert bob.list() == [case] and carol.open(case["id"]) == case
            assert stranger.list() == [foreign]
            refused("resource-not-found", stranger.open, case["id"], status=404)
            refused("resource-not-found", stranger.ready, case, status=404)
            refused("resource-not-found", bob.show, foreign, other_plan, status=404)
            assert stranger.candidates() == [] and owner.candidates() == []
            refused(
                "owner-required",
                bob.grant_worker,
                case,
                "bad-grant",
                "dave",
                status=403,
            )
            refused("worker-required", owner.ready, case, status=403)
            refused(
                "owner-required",
                bob.put_revision,
                case,
                "bad-plan",
                "plan",
                "plan",
                {},
                status=403,
            )
            refused(
                "unknown-worker",
                owner.grant_worker,
                case,
                "unknown",
                "unknown",
                status=400,
            )
            before = counts(database, case)
            assert owner.grant_worker(case, "grant-bob", "bob") == {"worker": "bob"}
            refused("request-conflict", owner.grant_worker, case, "grant-bob", "carol")
            assert (
                owner.put_revision(
                    case, "plan-v1", "plan", "plan", {"steps": ["verify"]}
                )
                == plan
            )
            refused(
                "request-conflict",
                owner.put_revision,
                case,
                "plan-v1",
                "plan",
                "plan",
                {},
            )
            refused(
                "resource-not-found",
                owner.create_occurrence,
                case,
                "foreign-ref",
                "bad",
                {**other_plan, "scope": foreign["address"]},
                [input_ref],
                [guidance],
                status=404,
            )
            refused(
                "resource-not-found",
                owner.create_occurrence,
                case,
                "missing-ref",
                "bad",
                plan,
                [{"id": "missing", "rev": str(uuid4())}],
                [guidance],
                status=404,
            )
            assert counts(database, case) == before

            task = owner.create_occurrence(
                case, "task", "task", plan, [input_ref], [guidance]
            )
            blocked = owner.create_occurrence(case, "blocked", "blocked", plan, [], [])
            prereq = owner.create_occurrence(case, "prereq", "prereq", plan, [], [])
            handoff = owner.create_occurrence(case, "handoff", "handoff", plan, [], [])
            retry = owner.create_occurrence(case, "retry", "retry", plan, [], [])
            failed = owner.create_occurrence(case, "failure", "failure", plan, [], [])
            edge = owner.add_dependency(case, "edge", "blocked", "prereq")
            assert bob.show(case, edge)["body"] == {
                "dependent": "blocked",
                "prerequisite": "prereq",
            }
            current_blocked = bob.show(case, {"id": "blocked"})
            assert current_blocked["body"]["dependencies"] == [edge]
            assert current_blocked["id"] != blocked
            before = counts(database, case)
            assert (
                owner.create_occurrence(
                    case,
                    "task",
                    "task",
                    {**plan, "scope": case["address"]},
                    [input_ref],
                    [guidance],
                )
                == task
            )
            refused(
                "request-conflict",
                owner.create_occurrence,
                case,
                "task",
                "task",
                plan,
                [],
                [guidance],
            )
            assert owner.add_dependency(case, "edge", "blocked", "prereq") == edge
            refused(
                "request-conflict", owner.add_dependency, case, "edge", "task", "prereq"
            )
            refused(
                "duplicate-dependency",
                owner.add_dependency,
                case,
                "dup",
                "blocked",
                "prereq",
            )
            refused(
                "dependency-cycle",
                owner.add_dependency,
                case,
                "cycle",
                "prereq",
                "blocked",
            )
            refused(
                "dependency-cycle", owner.add_dependency, case, "self", "task", "task"
            )
            refused(
                "resource-not-found",
                owner.add_dependency,
                case,
                "missing",
                "task",
                "missing",
                status=404,
            )
            refused(
                "owner-required",
                bob.add_dependency,
                case,
                "worker-edge",
                "task",
                "prereq",
                status=403,
            )
            refused(
                "owner-required",
                bob.create_occurrence,
                case,
                "worker-task",
                "bad",
                plan,
                [],
                [],
                status=403,
            )
            assert counts(database, case) == before
            candidates = bob.candidates()
            assert candidates == [
                {"case": case, "ready": [failed, handoff, prereq, retry, task]}
            ]
            assert cli(base, "bob", "candidates") == candidates
            assert cli(base, "bob", "ready", case["id"]) == candidates[0]
            refused("not-ready", bob.claim, case, "stale-blocked", blocked, 60)
            refused("not-ready", bob.claim, case, "blocked", current_blocked["id"], 60)
            refused(
                "worker-required",
                owner.claim,
                case,
                "owner-claim",
                task,
                60,
                status=403,
            )
            refused(
                "resource-not-found",
                stranger.claim,
                case,
                "foreign-claim",
                task,
                60,
                status=404,
            )
            refused(
                "resource-not-found",
                bob.claim,
                case,
                "foreign-pin",
                {**task, "scope": foreign["address"]},
                60,
                status=404,
            )
            assert counts(database, case) == before

            barrier = Barrier(2)

            def race(worker):
                with Client(base, TOKENS[worker]) as client:
                    barrier.wait(timeout=5)
                    try:
                        return worker, client.claim(case, "race", task, 60)
                    except httpx.HTTPStatusError as exc:
                        assert exc.response.status_code == 409
                        assert exc.response.json()["code"] == "not-ready"
                        return worker, None

            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(race, ("bob", "carol")))
            winners = [
                (worker, result) for worker, result in outcomes if result is not None
            ]
            assert len(winners) == 1 and len(attempts(database, case)) == 1
            winner, grant = winners[0]
            assert grant is not None
            first_client, other = (bob, carol) if winner == "bob" else (carol, bob)
            other_principal = "carol" if winner == "bob" else "bob"
            first_attempt = owner.show(case, grant["attempt"])
            assert first_attempt["body"]["worker"] == winner
            assert first_attempt["body"]["occurrence"] == task
            assert first_attempt["body"]["generation"] == 1
            assert "token" not in first_attempt["body"]
            assert lease(database, case, "task")["attempt_id"] == grant["attempt"]["id"]
            assert task not in other.ready(case)["ready"]
            refused("not-ready", other.claim, case, "stale-candidate", task, 60)
            assert (
                first_client.claim(case, "race", {**task, "scope": case["address"]}, 60)
                == grant
            )
            refused("request-conflict", first_client.claim, case, "race", task, 61)
            original = lease(database, case, "task")
            refused(
                "stale-acquisition",
                other.heartbeat,
                case,
                "foreign-heartbeat",
                "task",
                grant,
                3,
            )
            refused(
                "stale-acquisition",
                first_client.heartbeat,
                case,
                "wrong-token",
                "task",
                {**grant, "token": "invalid"},
                3,
            )
            wrong_attempt = {**grant, "attempt": {"id": f"attempt/{uuid4()}"}}
            refused(
                "stale-acquisition",
                first_client.heartbeat,
                case,
                "wrong-attempt",
                "task",
                wrong_attempt,
                3,
            )
            refused(
                "worker-required",
                owner.release,
                case,
                "owner-release",
                "task",
                grant,
                status=403,
            )
            assert lease(database, case, "task") == original
            heartbeat = first_client.heartbeat(
                case, "first-heartbeat", "task", grant, 3
            )
            extended = lease(database, case, "task")
            assert (extended["deadline"] - original["deadline"]).total_seconds() == 3
            assert heartbeat["deadline"] == extended["deadline"].isoformat()
            assert (
                first_client.heartbeat(case, "first-heartbeat", "task", grant, 3)
                == heartbeat
            )
            refused(
                "request-conflict",
                first_client.heartbeat,
                case,
                "first-heartbeat",
                "task",
                grant,
                4,
            )
            assert lease(database, case, "task") == extended

            # Each successive revision is resolvable, including the exact first snapshot.
            originals = [owner.show(case, pin) for pin in (plan, input_ref, guidance)]
            new_pins = [
                owner.put_revision(case, f"{kind}-v2", kind, kind, {"new": True})
                for kind in ("plan", "input", "guidance")
            ]
            for pin, current, prior in zip(
                (plan, input_ref, guidance), new_pins, originals, strict=True
            ):
                assert bob.show(case, pin) == prior
                assert bob.show(case, {"id": pin["id"]})["id"] == current
            assert owner.show(case, grant["attempt"]) == first_attempt
            assert first_attempt["body"]["plan"] == plan
            assert first_attempt["body"]["inputs"] == [input_ref]
            assert first_attempt["body"]["guidance"] == [guidance]

            # Expired acquisitions are fenced, including reacquisition by the same worker.
            expire(database, case, "task")
            expired = lease(database, case, "task")
            refused(
                "stale-acquisition",
                first_client.heartbeat,
                case,
                "expired",
                "task",
                grant,
                3,
            )
            assert lease(database, case, "task") == expired
            second = other.claim(case, "second", task, 60)
            assert (
                second["attempt"] != grant["attempt"]
                and second["token"] != grant["token"]
            )
            assert lease(database, case, "task")["worker"] == other_principal
            refused(
                "stale-acquisition",
                first_client.heartbeat,
                case,
                "old-other",
                "task",
                grant,
                3,
            )
            expire(database, case, "task")
            third = other.claim(case, "third", task, 60)
            assert (
                third["attempt"] != second["attempt"]
                and third["token"] != second["token"]
            )
            refused(
                "stale-acquisition",
                other.heartbeat,
                case,
                "old-same",
                "task",
                second,
                3,
            )
            third_lease = lease(database, case, "task")
            assert third_lease["attempt_id"] == third["attempt"]["id"]
            assert owner.show(case, grant["attempt"]) == first_attempt

            # A live release is replayable after handoff, while fresh old-token calls are fenced.
            a = bob.claim(case, "handoff-a", handoff, 60)
            ack = bob.release(case, "release-a", "handoff", a)
            assert ack == {"attempt_id": a["attempt"]["id"], "released": True}
            assert lease_row(database, case, "handoff") is None
            b = carol.claim(case, "handoff-b", handoff, 60)
            assert b["attempt"] != a["attempt"] and b["token"] != a["token"]
            b_lease = lease(database, case, "handoff")
            assert bob.release(case, "release-a", "handoff", a) == ack
            assert lease(database, case, "handoff") == b_lease
            refused(
                "stale-acquisition",
                bob.release,
                case,
                "release-a-delayed",
                "handoff",
                a,
            )
            assert lease(database, case, "handoff") == b_lease
            refused(
                "stale-acquisition",
                bob.heartbeat,
                case,
                "heartbeat-a-delayed",
                "handoff",
                a,
                3,
            )
            assert lease(database, case, "handoff") == b_lease
            refused(
                "request-conflict",
                bob.release,
                case,
                "release-a",
                "handoff",
                {**a, "token": "invalid"},
            )
            b_heartbeat = carol.heartbeat(case, "b-heartbeat", "handoff", b, 10)
            b_lease = lease(database, case, "handoff")

            # A fault after effects and receipt insertion rolls both back.
            before = counts(database, case)
            refused(
                "temporarily-unavailable",
                bob.claim,
                case,
                "fail-claim",
                failed,
                60,
                status=503,
            )
            assert counts(database, case) == before
            assert lease_row(database, case, "failure") is None

            # Raw Core writes, atomic batches and arbitrary callable surfaces are closed.
            protected = bob.show(case, task)
            protected_history = attempts(database, case)
            for url, method in (
                (case["address"] + "task", "PUT"),
                (case["address"] + "task", "PATCH"),
                (case["address"] + "task", "DELETE"),
                (case["address"] + "-", "POST"),
                (case["address"] + "-/create", "POST"),
                (case["address"] + "-/import", "POST"),
                (case["address"] + "-/batch", "POST"),
                (case["address"] + "task/-/call", "POST"),
                (f"{base}/bpim/v1/casefiles/{case['id']}/workflow/arbitrary", "POST"),
            ):
                assert httpx.request(
                    method, url, headers=headers("alice"), json={}
                ).status_code in (404, 405)
            assert counts(database, case) == before
            assert bob.show(case, task) == protected
            assert bob.show(case, {"id": task["id"]}) == protected
            assert attempts(database, case) == protected_history
            assert lease(database, case, "handoff") == b_lease

            # Responses deliberately lost at the HTTP boundary. The first retry recovers
            # the grant, allowing a heartbeat, then the service is restarted after expiry.
            claim_args = {"occurrence": retry, "duration_seconds": 3}
            attempts_before_claim = len(attempts(database, case))
            response = wire_call(base, "bob", case, "claim", "lost-claim", claim_args)
            assert response.status_code == 200
            del response
            retry_lease = lease(database, case, "retry")
            replayed = bob.claim(case, "lost-claim", retry, 3)
            assert replayed["attempt"]["id"] == retry_lease["attempt_id"]
            assert lease(database, case, "retry") == retry_lease
            assert len(attempts(database, case)) == attempts_before_claim + 1
            beat_args = {
                "occurrence_id": "retry",
                "attempt_id": replayed["attempt"]["id"],
                "token": replayed["token"],
                "duration_seconds": 2,
            }
            response = wire_call(base, "bob", case, "heartbeat", "lost-beat", beat_args)
            assert response.status_code == 200
            del response
            retry_extended = lease(database, case, "retry")
            assert (
                retry_extended["deadline"] - retry_lease["deadline"]
            ).total_seconds() == 2
            before_restart = counts(database, case)

        with service(database, base):
            # No receipt or acquisition was lost across the process restart.
            assert counts(database, case) == before_restart
            assert lease(database, case, "task") == third_lease
            refused(
                "stale-acquisition",
                other.heartbeat,
                case,
                "old-after-restart",
                "task",
                second,
                3,
            )
            assert lease(database, case, "task") == third_lease
            assert owner.show(case, grant["attempt"]) == first_attempt
            for pin, prior in zip((plan, input_ref, guidance), originals, strict=True):
                assert owner.show(case, pin) == prior
            assert bob.release(case, "release-a", "handoff", a) == ack
            refused(
                "stale-acquisition",
                bob.release,
                case,
                "release-after-restart",
                "handoff",
                a,
            )
            assert lease(database, case, "handoff") == b_lease

            with connect(database) as conn:
                while database_now(conn) <= retry_extended["deadline"]:
                    time.sleep(0.05)
            assert bob.claim(case, "lost-claim", retry, 3) == replayed
            assert bob.heartbeat(case, "lost-beat", "retry", replayed, 2) == {
                "attempt_id": replayed["attempt"]["id"],
                "deadline": retry_extended["deadline"].isoformat(),
            }
            refused("request-conflict", bob.claim, case, "lost-claim", retry, 4)
            refused(
                "request-conflict",
                bob.heartbeat,
                case,
                "lost-beat",
                "retry",
                replayed,
                3,
            )
            assert lease(database, case, "retry") == retry_extended
            assert counts(database, case) == before_restart
            fresh = bob.claim(case, "new-claim", retry, 60)
            assert (
                fresh["attempt"] != replayed["attempt"]
                and fresh["token"] != replayed["token"]
            )
            refused(
                "stale-acquisition",
                bob.heartbeat,
                case,
                "old-retry-token",
                "retry",
                replayed,
                2,
            )
            recovered = bob.claim(case, "fail-claim", failed, 60)
            assert (
                lease(database, case, "failure")["attempt_id"]
                == recovered["attempt"]["id"]
            )

            # Controlled active-generation change. Old keyed calls must be refused
            # before lookup, including exact replays of already-successful operations.
            assert carol.heartbeat(case, "b-heartbeat", "handoff", b, 10) == b_heartbeat
            before = counts(database, case)
            history = attempts(database, case)
            with arrangement(database) as conn:
                conn.execute(
                    "UPDATE bpim_registry.casefile SET generation = 2 WHERE id = %s",
                    (case["id"],),
                )
            refused(
                "stale-generation",
                carol.heartbeat,
                case,
                "b-heartbeat",
                "handoff",
                b,
                10,
            )
            refused(
                "stale-generation",
                carol.heartbeat,
                case,
                "generation-heartbeat",
                "handoff",
                b,
                10,
            )
            refused("stale-generation", carol.claim, case, "handoff-b", handoff, 60)
            refused(
                "stale-generation",
                owner.put_revision,
                case,
                "plan-v1",
                "plan",
                "plan",
                {"steps": ["verify"]},
            )
            current = carol.open(case["id"])
            assert current["generation"] == 2
            refused(
                "stale-acquisition",
                carol.heartbeat,
                current,
                "wrong-generation-token",
                "handoff",
                b,
                3,
            )
            assert lease(database, case, "handoff") == b_lease
            assert counts(database, case) == before
            assert attempts(database, case) == history
            next_grant = carol.claim(current, "handoff-b", handoff, 60)
            assert (
                next_grant["attempt"] != b["attempt"]
                and next_grant["token"] != b["token"]
            )
            assert lease(database, case, "handoff")["generation"] == 2


def test_heartbeat_checks_clock_after_case_lock(database):  # noqa: F811
    base = origin()
    with (
        service(database, base),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as bob,
    ):
        case, plan, _, _ = setup_case(owner)
        task = owner.create_occurrence(case, "task", "task", plan, [], [])
        grant = bob.claim(case, "claim", task, 5)
        original = lease(database, case, "task")
        with ThreadPoolExecutor(max_workers=1) as pool, connect(database) as lock:
            lock.execute(
                "SELECT id FROM bpim_registry.lock_case(%s)",
                (case["id"],),
            )
            future = pool.submit(bob.heartbeat, case, "waiting-beat", "task", grant, 2)
            with connect(database) as observer:
                observer.autocommit = True
                while True:
                    now = database_now(observer)
                    assert now < original["deadline"], (
                        "heartbeat did not wait before expiry"
                    )
                    waiting = observer.execute(
                        "SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                        "AND query LIKE 'SELECT * FROM bpim_registry.lock_case(%'"
                    ).fetchone()
                    if waiting:
                        break
                    assert not future.done()
                    time.sleep(0.025)
                while database_now(observer) <= original["deadline"]:
                    time.sleep(0.025)
            assert not future.done()
            lock.commit()
            refused("stale-acquisition", future.result, timeout=5)
        assert lease(database, case, "task") == original
        assert len(attempts(database, case)) == 1


def test_initialize_migrates_existing_case(predecessor_database):  # noqa: F811
    base = origin()
    dsn = install_predecessor(predecessor_database, 1, base)
    before_restart = migration_snapshot(dsn)
    case = {
        "id": "00000000-0000-4000-8000-000000000003",
        "address": base + "/scopes/00000000-0000-4000-8000-000000000001/",
        "generation": 1,
        "state": "active",
    }
    original = {
        "id": {"id": "casefile", "rev": "00000000-0000-4000-8000-000000000002"},
        "type": "bpim/casefile",
        "body": {"title": "Existing case"},
    }
    for _ in range(2):
        with service(dsn, base), Client(base, TOKENS["alice"]) as owner:
            assert owner.open(case["id"]) == case
            assert owner.create("legacy", "Existing case") == case
            assert owner.show(case, original["id"]) == original
            response = httpx.get(
                case["address"] + "casefile",
                headers=headers("alice"),
                params={"revision": original["id"]["rev"]},
            )
            assert response.status_code == 200 and response.json() == original
            assert response.headers["ETag"] == f'"{original["id"]["rev"]}"'
            assert migration_snapshot(dsn) == before_restart
    with service(dsn, base), Client(base, TOKENS["alice"]) as owner:
        assert owner.open(case["id"]) == case
        assert owner.create("legacy", "Existing case") == case
        assert owner.show(case, original["id"]) == original
        with connect(dsn) as conn:
            migrated = conn.execute(
                "SELECT id, rev, type, body FROM bpim_scopes.resource_revision WHERE scope_id = %s",
                (scope_id(case),),
            ).fetchone()
            assert migrated == {
                **original["id"],
                "type": original["type"],
                "body": original["body"],
            }
        assert cli(
            base,
            "alice",
            "workflow",
            case["id"],
            "grant-worker",
            "--generation",
            "1",
            "--request-id",
            "grant",
            data={"worker": "bob"},
        ) == {"worker": "bob"}
        plan = cli(
            base,
            "alice",
            "workflow",
            case["id"],
            "put-revision",
            "--generation",
            "1",
            "--request-id",
            "plan",
            data={"id": "plan", "kind": "plan", "body": {}},
        )
        task = owner.create_occurrence(case, "task", "task", plan, [], [])
        with Client(base, TOKENS["bob"]) as worker:
            grant = worker.claim(case, "claim", task, 30)
            assert worker.show(case, grant["attempt"])["body"]["plan"] == plan
