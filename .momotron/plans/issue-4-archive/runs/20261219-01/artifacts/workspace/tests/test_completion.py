"""Completion, plan decisions and successor dispatch over the public HTTP API."""

import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from functools import partial
from uuid import uuid4

import httpx
import pytest
from test_integration import (
    TOKENS,
    arrangement,
    database,  # noqa: F401
    headers,
    install_predecessor,
    migration_snapshot,
    predecessor_database,  # noqa: F401
    service,
)
from test_workflow import (
    connect,
    counts,
    database_now,
    expire,
    lease,
    lease_row,
    origin,
    refused,
    scope_id,
    setup_case,
    wire_call,
)

from bpim.client import Client

COMMIT = "a" * 40
OTHER_COMMIT = "b" * 64
REVIEW = {"required": True, "approvers": ["dave"]}
GATES = {"review": REVIEW, "other": {"required": True, "approvers": ["erin"]}}
UNGATED = {"review": {"required": False, "approvers": []}}


@pytest.fixture
def humans(monkeypatch):
    monkeypatch.setenv("BPIM_HUMANS", json.dumps(["dave", "erin"]))
    monkeypatch.setitem(TOKENS, "erin", "test-erin-secret")


@contextmanager
def actors(base):
    with ExitStack() as stack:
        yield tuple(
            stack.enter_context(Client(base, TOKENS[principal]))
            for principal in ("alice", "bob", "carol", "dave", "erin")
        )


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


def active_plan(client, case, active, plan):
    current = client.show(case, {"id": "workflow/active-plan"})
    assert current["id"] == active
    assert current["body"]["plan"] == plan
    return current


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


def completion_args(task, grant, result):
    return {
        "occurrence_id": task["id"],
        "attempt_id": grant["attempt"]["id"],
        "token": grant["token"],
        "submission": result,
    }


def complete(worker, case, key, task, grant, result):
    return worker.workflow(
        case, "complete", key, **completion_args(task, grant, result)
    )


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


def assert_receipt_only(before, after):
    assert len(after) == len(before) + 1
    assert [row for row in after if row["relation"] != "receipt"] == [
        row for row in before if row["relation"] != "receipt"
    ]


def accepted_once(dsn, case, grant, ack):
    with connect(dsn) as conn:
        rows = conn.execute(
            "SELECT result FROM bpim_scopes.completion WHERE scope_id = %s "
            "AND attempt_id = %s",
            (scope_id(case), grant["attempt"]["id"]),
        ).fetchall()
        assert rows == [{"result": ack}]


def receipt_count(dsn, case, key):
    with connect(dsn) as conn:
        row = conn.execute(
            "SELECT count(*) AS n FROM bpim_registry.workflow_request "
            "WHERE case_id = %s AND request_id = %s",
            (case["id"], key),
        ).fetchone()
        assert row is not None
        return row["n"]


def assert_completion(client, case, task, grant, submitted, ack, expected_state):
    assert set(ack) == {
        "outcome",
        "occurrence",
        "evidence",
        "proposal",
        "active",
        "decision",
    }
    current = client.show(case, {"id": task["id"]})
    assert current["id"] == ack["occurrence"]
    assert current["body"]["state"] == expected_state
    assert current["body"]["outcome"] == ack["outcome"]
    outcome = client.show(case, ack["outcome"])
    for key in ("verdict", "commit"):
        assert outcome["body"][key] == submitted[key]
    assert outcome["body"]["attempt"] == grant["attempt"]
    assert outcome["body"]["evidence"] == ack["evidence"]
    assert outcome["body"]["proposal"] == ack["proposal"]
    evidence = client.show(case, ack["evidence"])
    assert evidence["body"]["data"] == submitted["evidence"]
    assert evidence["body"]["refs"] == submitted["refs"]
    assert evidence["body"]["attempt"] == grant["attempt"]
    assert evidence["body"]["commit"] == submitted["commit"]
    assert evidence["body"]["verdict"] == submitted["verdict"]
    return outcome, evidence


def pending_proposal(client, case, result, active, draft, obligations):
    proposal = client.show(case, result["proposal"])
    assert proposal["body"]["state"] == "pending"
    assert proposal["body"]["generation"] == case["generation"]
    assert proposal["body"]["base"] == active
    assert proposal["body"]["plan"] == draft
    assert proposal["body"]["gate"]["required"] is True
    assert proposal["body"]["gate"]["approvers"] == ["dave"]
    pins = proposal["body"]["obligations"]
    assert len(pins) == obligations
    assert len({pin["id"] for pin in pins}) == obligations
    for pin in pins:
        assert client.show(case, pin)["id"] == pin
    return proposal


def assert_ready(case, clients, *pins):
    expected = sorted(pins, key=lambda pin: pin["id"])
    for client in clients:
        assert client.ready(case) == {"case": case, "ready": expected}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def commit_fixture(repo, message):
    git(repo, "add", "fixture.py", "test_fixture.py")
    git(
        repo,
        "-c",
        "user.name=Integration fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "--quiet",
        "-m",
        message,
    )
    return git(repo, "rev-parse", "HEAD")


def integration_submission(repo, refs, amendment=None):
    # The command runs against an actual checked-out, clean Git revision. Keep the
    # exact argv and observed output rather than synthesizing a test verdict.
    assert not git(repo, "status", "--porcelain")
    commit = git(repo, "rev-parse", "HEAD")
    command = [sys.executable, "-B", "-m", "unittest", "-v", "test_fixture"]
    result = subprocess.run(
        command, cwd=repo, capture_output=True, text=True, check=False
    )
    return {
        "verdict": "passed" if result.returncode == 0 else "failed",
        "commit": commit,
        "evidence": {
            "command": command,
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        },
        "refs": list(refs),
        "amendment": amendment,
    }


def test_gated_completion_approval_and_retest(database, humans, tmp_path):  # noqa: F811
    base = origin()
    # Both commits belong to a temporary fixture repository, not the bpim worktree.
    repo = tmp_path / "integration"
    repo.mkdir()
    git(repo, "init", "--quiet")
    (repo / "fixture.py").write_text("def integration():\n    return False\n")
    (repo / "test_fixture.py").write_text(
        "import unittest\nfrom fixture import integration\n\n"
        "class IntegrationTest(unittest.TestCase):\n"
        "    def test_integration(self):\n        self.assertTrue(integration())\n"
    )
    failed_commit = commit_fixture(repo, "Deliberately failing integration fixture")

    with actors(base) as (owner, bob, carol, dave, erin):
        with service(database, base, fail_request="fail-completion"):
            case, plan, input_ref, guidance = setup_case(owner)
            configured = configure(owner, case, "policy", GATES)
            empty = configured["active"]
            active_plan(owner, case, empty, None)
            assert dave.open(case["id"]) == case
            assert erin.open(case["id"]) == case
            assert dave.candidates() == []
            refused("worker-required", dave.ready, case, status=403)
            refused(
                "owner-required",
                dave.put_revision,
                case,
                "human-draft",
                "bad",
                "plan",
                {},
                status=403,
            )
            refused(
                "plan-not-active",
                owner.create_occurrence,
                case,
                "before-initial",
                "bad",
                plan,
                [],
                [],
            )
            refused(
                "owner-required",
                bob.workflow,
                case,
                "propose-plan",
                "worker-plan",
                base=empty,
                plan=plan,
                status=403,
            )

            initial = propose(owner, case, "initial", empty, plan)
            assert initial["active"] == empty and initial["decision"] is None
            pending_proposal(dave, case, initial, empty, plan, 0)
            refused(
                "duplicate-proposal",
                propose,
                owner,
                case,
                "duplicate-initial",
                empty,
                plan,
            )
            refused(
                "approver-required",
                decide,
                erin,
                case,
                "cross-gate-initial",
                initial["proposal"],
                empty,
                status=403,
            )
            refused(
                "approver-required",
                decide,
                bob,
                case,
                "worker-initial",
                initial["proposal"],
                empty,
                status=403,
            )
            competing_plan = owner.put_revision(
                case, "competing", "competing", "plan", {"steps": ["other"]}
            )
            competing = propose(
                owner, case, "competing-proposal", empty, competing_plan
            )
            first = decide(dave, case, "approve-initial", initial["proposal"], empty)
            assert first["decision"] is not None
            active = first["active"]
            assert active != empty
            active_plan(owner, case, active, plan)
            assert owner.show(case, first["proposal"])["body"]["state"] == "approved"
            assert owner.show(case, initial["proposal"])["body"]["state"] == "pending"
            refused("stale-base", propose, owner, case, "stale-base", empty, plan)
            before_stale = state(database, case)
            refused(
                "stale-base",
                decide,
                dave,
                case,
                "superseded-initial",
                competing["proposal"],
                empty,
            )
            refused(
                "stale-proposal",
                decide,
                dave,
                case,
                "rebased-initial",
                competing["proposal"],
                active,
            )
            assert state(database, case) == before_stale

            task = owner.create_occurrence(
                case, "integration", "integration", plan, [input_ref], [guidance]
            )
            refused(
                "worker-required", dave.claim, case, "human-claim", task, 60, status=403
            )
            grant = bob.claim(case, "claim-integration", task, 60)
            dispatch = owner.show(case, grant["attempt"])
            draft = owner.put_revision(
                case, "amendment", "revised-plan", "plan", {"steps": ["fix", "retest"]}
            )
            # Drafts with new IDs and revisions cannot be dispatched before approval.
            refused(
                "plan-not-active",
                owner.create_occurrence,
                case,
                "draft-work",
                "bad",
                draft,
                [],
                [],
            )
            revised_input = owner.put_revision(
                case, "input-v2", "input", "input", {"new": True}
            )
            revised_guidance = owner.put_revision(
                case, "guidance-v2", "guidance", "guidance", {"new": True}
            )
            assert dispatch["body"]["plan"] == plan
            assert dispatch["body"]["inputs"] == [input_ref]
            assert dispatch["body"]["guidance"] == [guidance]
            active_plan(owner, case, active, plan)

            amendment = {"plan": draft, "fix": "fix", "retest": "retest"}
            failed = integration_submission(repo, [input_ref, guidance], amendment)
            assert (
                failed["verdict"] == "failed" and failed["evidence"]["exit_code"] != 0
            )
            assert failed["commit"] == failed_commit
            before = state(database, case)
            before_task = owner.show(case, task)
            original_lease = lease(database, case, "integration")
            for invalid_ref in (
                {**input_ref, "scope": base + "/scopes/foreign/"},
                {"id": input_ref["id"], "rev": str(uuid4())},
                draft,
            ):
                refused(
                    "resource-not-found",
                    complete,
                    bob,
                    case,
                    "invalid-ref",
                    task,
                    grant,
                    {**failed, "refs": [invalid_ref]},
                    status=404,
                )
            assert state(database, case) == before
            refused(
                "temporarily-unavailable",
                complete,
                bob,
                case,
                "fail-completion",
                task,
                grant,
                failed,
                status=503,
            )
            assert state(database, case) == before
            assert lease(database, case, "integration") == original_lease
            assert owner.show(case, {"id": task["id"]}) == before_task
            assert owner.show(case, task) == before_task
            assert owner.show(case, grant["attempt"]) == dispatch
            active_plan(owner, case, active, plan)
            for successor_id in ("fix", "retest"):
                refused(
                    "resource-not-found",
                    owner.show,
                    case,
                    {"id": successor_id},
                    status=404,
                )
            assert_ready(case, (bob, carol))

        with service(database, base, fail_request="fail-approval"):
            assert state(database, case) == before
            assert owner.show(case, {"id": task["id"]}) == before_task
            # The rollback retry and a fresh-key submission overlap before either
            # can accept. Both must recover one outcome and one set of obligations.
            with (
                Client(base, TOKENS["bob"]) as second_bob,
                ThreadPoolExecutor(max_workers=2) as pool,
                connect(database) as lock,
                connect(database) as observer,
            ):
                observer.autocommit = True
                lock.execute(
                    "SELECT id FROM bpim_registry.lock_case(%s)",
                    (case["id"],),
                )
                retry = pool.submit(
                    complete, bob, case, "fail-completion", task, grant, failed
                )
                first_waiter = wait_for_case_lock(observer, [retry], 1)
                fresh = pool.submit(
                    complete,
                    second_bob,
                    case,
                    "overlap-completion",
                    task,
                    grant,
                    failed,
                )
                assert first_waiter < wait_for_case_lock(observer, [retry, fresh], 2)
                lock.commit()
                ack = retry.result(timeout=5)
                assert fresh.result(timeout=5) == ack
            assert receipt_count(database, case, "fail-completion") == 1
            assert receipt_count(database, case, "overlap-completion") == 1
            original_outcome, original_evidence = assert_completion(
                owner, case, task, grant, failed, ack, "failed"
            )
            assert ack["active"] == active and ack["decision"] is None
            assert lease_row(database, case, "integration") is None
            accepted_once(database, case, grant, ack)
            proposal = pending_proposal(dave, case, ack, active, draft, 2)
            assert proposal["body"]["evidence"] == ack["evidence"]
            assert proposal["body"]["attempt"] == grant["attempt"]
            obligations = proposal["body"]["obligations"]
            assert {pin["id"] for pin in obligations} == {"fix", "retest"}
            for pin in obligations:
                assert owner.show(case, pin)["body"]["state"] == "pending"
            active_plan(owner, case, active, plan)
            assert_ready(case, (bob, carol))
            refused(
                "plan-not-active",
                owner.create_occurrence,
                case,
                "pending-draft",
                "bad",
                draft,
                [],
                [],
            )

            # Erin has case-wide visibility through a different gate. The owner
            # cannot remove required approval while this proposal is pending.
            changed_gates = {
                "review": {"required": False, "approvers": ["erin"]},
                "other": GATES["other"],
            }
            before_approval = state(database, case)
            refused(
                "pending-proposal",
                configure,
                owner,
                case,
                "change-policy",
                changed_gates,
            )
            assert owner.show(case, {"id": ack["proposal"]["id"]}) == proposal
            assert erin.show(case, ack["proposal"]) == proposal
            refused(
                "approver-required",
                decide,
                erin,
                case,
                "wrong-gate",
                ack["proposal"],
                active,
                status=403,
            )
            refused(
                "approver-required",
                decide,
                bob,
                case,
                "self-review",
                ack["proposal"],
                active,
                status=403,
            )
            refused(
                "stale-base",
                decide,
                dave,
                case,
                "stale-review-base",
                ack["proposal"],
                empty,
            )
            refused(
                "temporarily-unavailable",
                decide,
                dave,
                case,
                "fail-approval",
                ack["proposal"],
                active,
                status=503,
            )
            assert state(database, case) == before_approval
            assert_ready(case, (bob, carol))
            active_plan(owner, case, active, plan)
            assert owner.show(case, {"id": ack["proposal"]["id"]}) == proposal
            assert_completion(owner, case, task, grant, failed, ack, "failed")
            assert owner.show(case, ack["outcome"]) == original_outcome
            assert owner.show(case, ack["evidence"]) == original_evidence
            for pin in obligations:
                assert owner.show(case, {"id": pin["id"]})["id"] == pin

        with service(database, base):
            assert state(database, case) == before_approval
            assert owner.show(case, ack["evidence"]) == original_evidence
            assert owner.show(case, ack["outcome"]) == original_outcome
            # Lose a successfully committed approval response at the wire boundary.
            response = wire_call(
                base,
                "dave",
                case,
                "decide-plan",
                "fail-approval",
                {
                    "proposal": ack["proposal"],
                    "base": active,
                    "decision": "approve",
                },
            )
            assert response.status_code == 200
            del response
            after_approval = state(database, case)
            approved = decide(dave, case, "fail-approval", ack["proposal"], active)
            assert state(database, case) == after_approval
            assert approved["active"] != active
            active_plan(owner, case, approved["active"], draft)
            decision = owner.show(case, approved["decision"])
            assert decision["body"]["decision"] == "approve"
            assert decision["body"]["principal"] == "dave"
            assert decision["body"]["proposal"] == ack["proposal"]
            assert decision["body"]["base"] == active
            assert decision["body"]["plan"] == draft
            assert owner.show(case, approved["proposal"])["body"]["state"] == "approved"
            assert owner.show(case, ack["proposal"]) == proposal
            refused(
                "stale-base", decide, dave, case, "late-review", ack["proposal"], active
            )
            refused(
                "request-conflict",
                decide,
                dave,
                case,
                "fail-approval",
                ack["proposal"],
                active,
                "reject",
            )
            assert state(database, case) == after_approval
            updated = configure(owner, case, "change-policy", changed_gates)
            assert updated["policy"] != configured["policy"]
            assert updated["active"] == approved["active"]
            assert (
                decide(dave, case, "fail-approval", ack["proposal"], active) == approved
            )

            fix = owner.show(case, {"id": "fix"})["id"]
            retest = owner.show(case, {"id": "retest"})["id"]
            assert_ready(case, (bob, carol), fix)
            refused("not-ready", carol.claim, case, "early-retest", retest, 60)
            fix_grant = bob.claim(case, "claim-fix", fix, 60)
            assert_ready(case, (bob, carol))
            assert owner.show(case, fix_grant["attempt"])["body"]["plan"] == draft
            (repo / "fixture.py").write_text("def integration():\n    return True\n")
            fixed_commit = commit_fixture(repo, "Fix integration fixture")
            assert fixed_commit != failed_commit
            fixed = integration_submission(repo, [input_ref, guidance])
            assert fixed["verdict"] == "passed" and fixed["commit"] == fixed_commit
            fix_ack = complete(bob, case, "complete-fix", fix, fix_grant, fixed)
            assert_completion(owner, case, fix, fix_grant, fixed, fix_ack, "completed")
            retest = owner.show(case, {"id": "retest"})["id"]
            assert_ready(case, (bob, carol), retest)
            retest_grant = carol.claim(case, "claim-retest", retest, 60)
            retest_dispatch = owner.show(case, retest_grant["attempt"])
            assert retest_dispatch["body"]["expected_commit"] == fixed_commit
            assert retest_dispatch["body"]["fix_outcome"] == fix_ack["outcome"]
            assert retest_dispatch["body"]["plan"] == draft
            tested = integration_submission(repo, [input_ref, guidance])
            assert tested["verdict"] == "passed" and tested["commit"] == fixed_commit
            before_retest = state(database, case)
            refused(
                "commit-mismatch",
                complete,
                carol,
                case,
                "wrong-commit",
                retest,
                retest_grant,
                {**tested, "commit": failed_commit},
            )
            assert state(database, case) == before_retest
            retest_ack = complete(
                carol, case, "complete-retest", retest, retest_grant, tested
            )
            assert_completion(
                owner, case, retest, retest_grant, tested, retest_ack, "completed"
            )
            assert fix_ack["evidence"] != retest_ack["evidence"]
            assert_ready(case, (bob, carol))

            # Every old reference remains resolvable after the new plan and retest.
            assert owner.show(case, ack["outcome"]) == original_outcome
            assert owner.show(case, ack["evidence"]) == original_evidence
            assert owner.show(case, grant["attempt"]) == dispatch
            assert owner.show(case, approved["decision"]) == decision
            assert owner.show(case, {"id": "input"})["id"] == revised_input
            assert owner.show(case, {"id": "guidance"})["id"] == revised_guidance
            before_replay = state(database, case)
            assert complete(bob, case, "fail-completion", task, grant, failed) == ack
            assert state(database, case) == before_replay
            assert (
                complete(bob, case, "fresh-completion-key", task, grant, failed) == ack
            )
            assert_receipt_only(before_replay, state(database, case))
            accepted_once(database, case, grant, ack)
            assert_ready(case, (bob, carol))


def test_rejected_amendment_keeps_active_plan(database, humans):  # noqa: F811
    base = origin()
    with service(database, base), actors(base) as (owner, bob, carol, dave, erin):
        case, plan, input_ref, guidance = setup_case(owner)
        configured = configure(owner, case, "policy", GATES)
        initial = propose(owner, case, "initial", configured["active"], plan)
        active = decide(
            dave, case, "initial-review", initial["proposal"], configured["active"]
        )["active"]
        task = owner.create_occurrence(
            case, "task", "task", plan, [input_ref], [guidance]
        )
        dependent = owner.create_occurrence(
            case, "dependent", "dependent", plan, [], []
        )
        owner.add_dependency(case, "edge", "dependent", "task")
        grant = bob.claim(case, "claim", task, 60)
        draft = owner.put_revision(
            case, "draft", "plan", "plan", {"steps": ["fix", "retest"]}
        )
        failed = submission(
            [input_ref, guidance],
            verdict="failed",
            amendment={"plan": draft, "fix": "fix", "retest": "retest"},
        )
        ack = complete(bob, case, "complete", task, grant, failed)
        original_outcome, original_evidence = assert_completion(
            owner, case, task, grant, failed, ack, "failed"
        )
        pending_proposal(owner, case, ack, active, draft, 2)
        before = state(database, case)
        refused(
            "approver-required",
            decide,
            erin,
            case,
            "cross-gate",
            ack["proposal"],
            active,
            "reject",
            status=403,
        )
        assert state(database, case) == before
        declined = decide(dave, case, "reject", ack["proposal"], active, "reject")
        assert declined["active"] == active
        assert declined["decision"] is not None
        decision = owner.show(case, declined["decision"])
        assert decision["body"]["decision"] == "reject"
        assert decision["body"]["principal"] == "dave"
        assert decision["body"]["proposal"] == ack["proposal"]
        assert owner.show(case, declined["proposal"])["body"]["state"] == "rejected"
        current = owner.show(case, {"id": task["id"]})
        assert current["body"]["state"] == "failed"
        assert current["body"]["outcome"] == ack["outcome"]
        for obligation in ("fix", "retest"):
            successor = owner.show(case, {"id": obligation})
            assert successor["body"]["state"] == "rejected"
            refused(
                "not-ready",
                carol.claim,
                case,
                f"rejected-{obligation}",
                successor["id"],
                60,
            )
        active_plan(owner, case, active, plan)
        assert_ready(case, (bob, carol))
        refused(
            "not-ready",
            carol.claim,
            case,
            "blocked-dependent",
            owner.show(case, {"id": dependent["id"]})["id"],
            60,
        )
        refused(
            "plan-not-active",
            owner.create_occurrence,
            case,
            "rejected-draft",
            "bad",
            draft,
            [],
            [],
        )
        after = state(database, case)
        assert (
            decide(dave, case, "reject", ack["proposal"], active, "reject") == declined
        )
        refused(
            "stale-proposal",
            decide,
            dave,
            case,
            "approve-rejected",
            ack["proposal"],
            active,
        )
        assert state(database, case) == after
        assert owner.show(case, ack["outcome"]) == original_outcome
        assert owner.show(case, ack["evidence"]) == original_evidence

        # The current active base alone is insufficient to decide a proposal
        # from an obsolete case generation, even with a currently valid human.
        replacement = owner.put_revision(
            case, "replacement", "replacement", "plan", {"steps": ["verify"]}
        )
        pending = propose(owner, case, "next-generation-plan", active, replacement)
        pending_proposal(dave, case, pending, active, replacement, 0)
        with arrangement(database) as conn:
            conn.execute(
                "UPDATE bpim_registry.casefile SET generation = 2 WHERE id = %s",
                (case["id"],),
            )
        current_case = dave.open(case["id"])
        assert current_case["generation"] == 2
        before = state(database, current_case)
        refused(
            "stale-generation",
            decide,
            dave,
            case,
            "reject",
            ack["proposal"],
            active,
            "reject",
        )
        refused(
            "stale-generation",
            decide,
            dave,
            current_case,
            "old-proposal",
            pending["proposal"],
            active,
        )
        refused(
            "stale-generation",
            decide,
            dave,
            current_case,
            "reject",
            ack["proposal"],
            active,
            "reject",
        )
        assert state(database, current_case) == before
        new_proposal = propose(
            owner, current_case, "next-generation-plan", active, replacement
        )
        assert new_proposal["proposal"] != pending["proposal"]
        pending_proposal(dave, current_case, new_proposal, active, replacement, 0)
        approved = decide(
            dave,
            current_case,
            "new-generation-review",
            new_proposal["proposal"],
            active,
        )
        active_plan(owner, current_case, approved["active"], replacement)


def test_ungated_amendment_failed_fix_and_legacy_adoption(predecessor_database, humans):  # noqa: F811
    base = origin()
    dsn = install_predecessor(predecessor_database, 2, base)
    before_restart = migration_snapshot(dsn)
    case = {
        "id": "00000000-0000-4000-8000-000000000013",
        "address": base + "/scopes/00000000-0000-4000-8000-000000000011/",
        "generation": 1,
        "state": "active",
    }
    plan = {"id": "plan", "rev": "00000000-0000-4000-8000-000000000021"}
    input_ref = {"id": "input", "rev": "00000000-0000-4000-8000-000000000022"}
    guidance = {"id": "guidance", "rev": "00000000-0000-4000-8000-000000000023"}
    task = {"id": "legacy-task", "rev": "00000000-0000-4000-8000-000000000024"}
    other = {"id": "legacy-pass", "rev": "00000000-0000-4000-8000-000000000025"}
    with connect(dsn) as conn:
        receipts = {
            r["principal"]: r["result"]
            for r in conn.execute(
                "SELECT principal, result FROM bpim_registry.workflow_request WHERE operation = 'claim'"
            )
        }
    grant, other_grant = receipts["bob"], receipts["carol"]
    with actors(base) as (owner, bob, carol, _, _):
        with service(dsn, base):
            assert bob.claim(case, "legacy-claim", task, 3600) == grant
            assert carol.claim(case, "legacy-pass-claim", other, 3600) == other_grant
            prior_attempt = owner.show(case, grant["attempt"])
            prior_plan = owner.show(case, plan)
            assert prior_attempt["body"]["plan"] == plan
            assert prior_attempt["body"]["inputs"] == [input_ref]
            assert prior_attempt["body"]["guidance"] == [guidance]
            assert prior_attempt["body"]["occurrence"] == task
            assert (
                owner.show(case, other_grant["attempt"])["body"]["occurrence"] == other
            )
            for worker in ("bob", "carol"):
                assert owner.grant_worker(case, f"grant-{worker}", worker) == {
                    "worker": worker
                }
            assert (
                owner.put_revision(
                    case, "plan-v1", "plan", "plan", {"steps": ["verify"]}
                )
                == plan
            )
            assert (
                owner.put_revision(
                    case, "input-v1", "input", "input", {"commit": "first"}
                )
                == input_ref
            )
            assert (
                owner.put_revision(
                    case, "guidance-v1", "guidance", "guidance", {"rule": "test"}
                )
                == guidance
            )
            assert migration_snapshot(dsn) == before_restart
        with service(dsn, base):
            assert owner.open(case["id"]) == case
            assert owner.show(case, grant["attempt"]) == prior_attempt
            assert owner.show(case, plan) == prior_plan
            assert bob.claim(case, "legacy-claim", task, 3600) == grant
            assert carol.claim(case, "legacy-pass-claim", other, 3600) == other_grant
            assert migration_snapshot(dsn) == before_restart
            legacy_result = submission()
            legacy_ack = complete(
                carol, case, "legacy-complete", other, other_grant, legacy_result
            )
            assert_completion(
                owner, case, other, other_grant, legacy_result, legacy_ack, "completed"
            )
            assert legacy_ack["active"] is None
            draft = owner.put_revision(
                case, "draft", "plan", "plan", {"steps": ["fix", "retest"]}
            )
            before = state(dsn, case)
            refused(
                "invalid-legacy-base",
                configure,
                owner,
                case,
                "adopt-draft",
                UNGATED,
                draft,
            )
            assert state(dsn, case) == before
            configured = configure(owner, case, "adopt-legacy", UNGATED, plan)
            active = configured["active"]
            active_plan(owner, case, active, plan)
            assert owner.show(case, grant["attempt"]) == prior_attempt
            before = state(dsn, case)
            refused(
                "invalid-legacy-base",
                configure,
                owner,
                case,
                "rewrite-legacy",
                UNGATED,
                draft,
            )
            refused(
                "plan-not-active",
                owner.create_occurrence,
                case,
                "draft-task",
                "bad",
                draft,
                [],
                [],
            )
            failed = submission(
                [input_ref, guidance],
                verdict="failed",
                amendment={"plan": draft, "fix": "fix", "retest": "retest"},
            )
            refused(
                "stale-base",
                complete,
                bob,
                case,
                "legacy-amendment",
                task,
                grant,
                failed,
            )
            assert state(dsn, case) == before
            bob.release(case, "legacy-release", task["id"], grant)
            new_grant = bob.claim(case, "adopted-claim", task, 60)
            ack = complete(bob, case, "failed", task, new_grant, failed)
            assert_completion(owner, case, task, new_grant, failed, ack, "failed")
            assert ack["active"] != active and ack["proposal"] is not None
            active_plan(owner, case, ack["active"], draft)
            proposal = owner.show(case, ack["proposal"])
            assert proposal["body"]["state"] == "approved"
            assert proposal["body"]["gate"]["required"] is False
            assert proposal["body"]["base"] == active
            assert proposal["body"]["plan"] == draft
            assert len(proposal["body"]["obligations"]) == 2
            fix = owner.show(case, {"id": "fix"})["id"]
            retest = owner.show(case, {"id": "retest"})["id"]
            assert_ready(case, (bob, carol), fix)
            refused("not-ready", carol.claim, case, "early-retest", retest, 60)
            fix_grant = bob.claim(case, "fix-claim", fix, 60)
            fix_failed = submission(
                [input_ref, guidance], verdict="failed", commit=OTHER_COMMIT
            )
            fix_ack = complete(bob, case, "fix-failed", fix, fix_grant, fix_failed)
            assert_completion(
                owner, case, fix, fix_grant, fix_failed, fix_ack, "failed"
            )
            assert fix_ack["proposal"] is None
            assert_ready(case, (bob, carol))
            refused("not-ready", carol.claim, case, "failed-fix-retest", retest, 60)
            accepted_once(dsn, case, new_grant, ack)
            accepted_once(dsn, case, fix_grant, fix_ack)
            assert owner.show(case, grant["attempt"]) == prior_attempt
            assert owner.show(case, plan) == prior_plan


def test_delivery_baseline_completion_migration(predecessor_database, humans):  # noqa: F811
    base = origin()
    dsn = install_predecessor(predecessor_database, 3, base)
    case = {
        "id": "00000000-0000-4000-8000-000000000013",
        "address": base + "/scopes/00000000-0000-4000-8000-000000000011/",
        "generation": 1,
        "state": "active",
    }
    old_pin = {
        "id": "process-run/00000000-0000-4000-8000-000000000053",
        "rev": "00000000-0000-4000-8000-000000000065",
    }
    with connect(dsn) as conn:
        receipt = conn.execute(
            "SELECT arguments, result FROM bpim_registry.workflow_request WHERE operation = 'complete'"
        ).fetchone()
        assert receipt is not None
    original = migration_snapshot(dsn)
    with actors(base) as (owner, _, carol, _, _):
        for _ in range(2):
            with service(dsn, base):
                assert owner.show(case, old_pin)["body"] == {
                    "steps": {},
                    "state": "open",
                }
                assert owner.open(case["id"]) == case
                assert (
                    carol.workflow(
                        case, "complete", "legacy-complete", **receipt["arguments"]
                    )
                    == receipt["result"]
                )
                assert migration_snapshot(dsn) == original
        with service(dsn, base):
            state_before_replay = state(dsn, case)
            assert (
                carol.workflow(case, "complete", "fresh-replay", **receipt["arguments"])
                == receipt["result"]
            )
            assert_receipt_only(state_before_replay, state(dsn, case))


def test_completion_replay_fencing_and_write_boundary(database, humans):  # noqa: F811
    base = origin()
    with actors(base) as (owner, bob, carol, _, _):
        with service(database, base):
            case, plan, input_ref, guidance = setup_case(owner)
            configured = configure(owner, case, "policy", UNGATED)
            proposed = propose(owner, case, "initial", configured["active"], plan)
            assert proposed["active"] != configured["active"]
            active_plan(owner, case, proposed["active"], plan)
            assert owner.show(case, proposed["proposal"])["body"]["state"] == "approved"
            task = owner.create_occurrence(
                case, "task", "task", plan, [input_ref], [guidance]
            )
            old = bob.claim(case, "old", task, 60)
            result = submission([input_ref, guidance], commit=OTHER_COMMIT)
            expire(database, case, "task")
            before = state(database, case)
            refused(
                "stale-acquisition", complete, bob, case, "expired", task, old, result
            )
            assert state(database, case) == before
            grant = bob.claim(case, "reacquire", task, 5)
            deadline = lease(database, case, task["id"])["deadline"]
            assert grant["attempt"] != old["attempt"] and grant["token"] != old["token"]
            before = state(database, case)
            refused(
                "stale-acquisition", complete, bob, case, "old-proof", task, old, result
            )
            refused(
                "stale-acquisition",
                complete,
                carol,
                case,
                "wrong-principal",
                task,
                grant,
                result,
            )
            refused(
                "stale-acquisition",
                complete,
                bob,
                case,
                "wrong-token",
                task,
                {**grant, "token": "wrong"},
                result,
            )
            refused(
                "worker-required",
                complete,
                owner,
                case,
                "owner-complete",
                task,
                grant,
                result,
                status=403,
            )
            for bad_commit in ("A" * 40, "a" * 39, "x" * 40):
                refused(
                    "invalid-parameter",
                    complete,
                    bob,
                    case,
                    "bad-commit",
                    task,
                    grant,
                    {**result, "commit": bad_commit},
                    status=400,
                )
            assert state(database, case) == before

            response = wire_call(
                base,
                "bob",
                case,
                "complete",
                "lost-completion",
                completion_args(task, grant, result),
            )
            assert response.status_code == 200
            del response
            assert lease_row(database, case, "task") is None
            after = state(database, case)
            assert receipt_count(database, case, "lost-completion") == 1
            with connect(database) as observer:
                while database_now(observer) <= deadline:
                    time.sleep(0.025)

        with service(database, base):
            assert state(database, case) == after
            with connect(database) as observer:
                assert database_now(observer) > deadline
            ack = complete(bob, case, "lost-completion", task, grant, result)
            assert_completion(owner, case, task, grant, result, ack, "completed")
            assert ack["proposal"] is None and ack["decision"] is None
            assert state(database, case) == after
            qualified = {
                **result,
                "refs": [{**ref, "scope": case["address"]} for ref in result["refs"]],
            }
            assert complete(bob, case, "fresh-key", task, grant, qualified) == ack
            assert complete(bob, case, "lost-completion", task, grant, qualified) == ack
            accepted_once(database, case, grant, ack)
            after_replay = state(database, case)
            assert_receipt_only(after, after_replay)
            refused(
                "request-conflict",
                complete,
                bob,
                case,
                "lost-completion",
                task,
                grant,
                {**result, "commit": COMMIT},
            )
            refused(
                "submission-conflict",
                complete,
                bob,
                case,
                "changed-payload",
                task,
                grant,
                {**result, "commit": COMMIT},
            )
            refused(
                "stale-acquisition",
                complete,
                bob,
                case,
                "changed-proof",
                task,
                {**grant, "token": "wrong"},
                result,
            )
            refused(
                "stale-acquisition",
                complete,
                carol,
                case,
                "wrong-replay-principal",
                task,
                grant,
                result,
            )
            refused(
                "stale-acquisition",
                complete,
                bob,
                case,
                "old-after-completion",
                task,
                old,
                result,
            )
            assert state(database, case) == after_replay

            # Neither Core nor arbitrary package/setup writes can forge completion
            # records, decisions, evidence or the trusted active-plan pointer.
            for pin in (
                ack["outcome"],
                ack["evidence"],
                ack["occurrence"],
                proposed["active"],
                proposed["proposal"],
            ):
                for method in ("PUT", "PATCH", "DELETE"):
                    assert httpx.request(
                        method,
                        case["address"] + pin["id"],
                        headers=headers("alice"),
                        json={},
                    ).status_code in (404, 405)
            for path in (
                "-",
                "-/create",
                "-/import",
                "-/batch",
                "workflow/active-plan/-/call",
            ):
                assert httpx.post(
                    case["address"] + path, headers=headers("alice"), json={}
                ).status_code in (404, 405)
            protected = proposed["active"]["id"]
            refused(
                "invalid-parameter",
                owner.put_revision,
                case,
                "forge-active",
                protected,
                "plan",
                {"plan": plan},
                status=400,
            )
            for kind in (
                "outcome",
                "evidence",
                "proposal",
                "decision",
                "policy",
                "active-plan",
                "occurrence",
                "attempt",
            ):
                refused(
                    "invalid-parameter",
                    owner.put_revision,
                    case,
                    f"forge-{kind}",
                    f"fake-{kind}",
                    kind,
                    {},
                    status=400,
                )
            package = f"{base}/bpim/v1/casefiles/{case['id']}/workflow/set-active-plan"
            assert httpx.post(
                package,
                headers={**headers("alice"), "Idempotency-Key": "forge"},
                json={"generation": case["generation"], "plan": plan},
            ).status_code in (404, 405)
            assert state(database, case) == after_replay

            live = owner.create_occurrence(case, "live", "live", plan, [], [])
            live_grant = carol.claim(case, "live-claim", live, 60)
            with arrangement(database) as conn:
                conn.execute(
                    "UPDATE bpim_registry.casefile SET generation = 2 WHERE id = %s",
                    (case["id"],),
                )
            before_generation = state(database, case)
            refused(
                "stale-generation",
                complete,
                bob,
                case,
                "lost-completion",
                task,
                grant,
                result,
            )
            refused(
                "stale-generation",
                complete,
                bob,
                case,
                "old-generation-fresh",
                task,
                grant,
                result,
            )
            refused(
                "stale-generation",
                complete,
                carol,
                case,
                "old-live-generation",
                live,
                live_grant,
                result,
            )
            current = carol.open(case["id"])
            assert current["generation"] == 2
            refused(
                "stale-acquisition",
                complete,
                carol,
                current,
                "current-generation-old-proof",
                live,
                live_grant,
                result,
            )
            assert state(database, case) == before_generation
            next_grant = carol.claim(current, "live-claim", live, 60)
            assert next_grant["attempt"] != live_grant["attempt"]
            next_ack = complete(
                carol, current, "new-generation", live, next_grant, result
            )
            assert_completion(
                owner, current, live, next_grant, result, next_ack, "completed"
            )


def wait_for_case_lock(observer, futures, number):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        assert all(not future.done() for future in futures)
        waiting = observer.execute(
            "SELECT pid FROM pg_stat_activity WHERE datname = current_database() "
            "AND wait_event_type = 'Lock' AND cardinality(pg_blocking_pids(pid)) > 0 "
            "AND query LIKE 'SELECT * FROM bpim_registry.lock_case(%'"
        ).fetchall()
        if len(waiting) == number:
            return {row["pid"] for row in waiting}
        time.sleep(0.025)
    pytest.fail(f"Expected {number} HTTP transactions waiting on the case lock")


@pytest.mark.parametrize(
    "blocker_first", [True, False], ids=["blocker-first", "completion-first"]
)
def test_completion_dependency_serialization(database, humans, blocker_first):  # noqa: F811
    base = origin()
    with service(database, base), actors(base) as (owner, bob, carol, _, _):
        case, plan, _, _ = setup_case(owner)
        task = owner.create_occurrence(case, "a", "a", plan, [], [])
        prerequisite = owner.create_occurrence(case, "b", "b", plan, [], [])
        configured = configure(owner, case, "policy", UNGATED, plan)
        grant = bob.claim(case, "claim-a", task, 60)
        result = submission()
        before = counts(database, case)
        live = lease(database, case, "a")
        calls = (
            partial(owner.add_dependency, case, "race-edge", "a", "b"),
            partial(complete, bob, case, "race-completion", task, grant, result),
        )
        if not blocker_first:
            calls = calls[::-1]
        with (
            ThreadPoolExecutor(max_workers=2) as pool,
            connect(database) as lock,
            connect(database) as observer,
        ):
            observer.autocommit = True
            lock.execute(
                "SELECT id FROM bpim_registry.lock_case(%s)",
                (case["id"],),
            )
            first = pool.submit(calls[0])
            first_waiter = wait_for_case_lock(observer, [first], 1)
            second = pool.submit(calls[1])
            both_waiters = wait_for_case_lock(observer, [first, second], 2)
            assert first_waiter < both_waiters
            lock.commit()
            winner = first.result(timeout=5)
            refused(
                "not-ready" if blocker_first else "occurrence-closed",
                second.result,
                timeout=5,
            )
        after = counts(database, case)
        assert after["receipts"] == before["receipts"] + 1
        assert_ready(case, (bob, carol), prerequisite)
        active_plan(owner, case, configured["active"], plan)
        if blocker_first:
            assert receipt_count(database, case, "race-edge") == 1
            assert receipt_count(database, case, "race-completion") == 0
            assert owner.show(case, winner)["body"] == {
                "dependent": "a",
                "prerequisite": "b",
            }
            current = owner.show(case, {"id": "a"})
            assert current["body"]["state"] == "open"
            assert current["body"]["dependencies"] == [winner]
            assert current["body"].get("outcome") is None
            assert lease(database, case, "a") == live
            assert after["resources"] == before["resources"] + 1
            assert after["revisions"] == before["revisions"] + 2
            with connect(database) as conn:
                assert (
                    conn.execute(
                        "SELECT 1 FROM bpim_scopes.completion WHERE scope_id = %s",
                        (scope_id(case),),
                    ).fetchone()
                    is None
                )
        else:
            assert receipt_count(database, case, "race-edge") == 0
            assert receipt_count(database, case, "race-completion") == 1
            assert_completion(owner, case, task, grant, result, winner, "completed")
            accepted_once(database, case, grant, winner)
            assert owner.show(case, {"id": "a"})["body"]["dependencies"] == []
            assert lease_row(database, case, "a") is None
            assert after["resources"] == before["resources"] + 2
            assert after["revisions"] == before["revisions"] + 3


def test_completion_checks_clock_after_case_lock(database, humans):  # noqa: F811
    base = origin()
    with service(database, base), actors(base) as (owner, bob, _, _, _):
        case, plan, _, _ = setup_case(owner)
        task = owner.create_occurrence(case, "task", "task", plan, [], [])
        grant = bob.claim(case, "claim", task, 5)
        original = lease(database, case, "task")
        before = state(database, case)
        with (
            ThreadPoolExecutor(max_workers=1) as pool,
            connect(database) as lock,
            connect(database) as observer,
        ):
            observer.autocommit = True
            lock.execute(
                "SELECT id FROM bpim_registry.lock_case(%s)",
                (case["id"],),
            )
            future = pool.submit(
                complete, bob, case, "waiting-completion", task, grant, submission()
            )
            wait_for_case_lock(observer, [future], 1)
            assert database_now(observer) < original["deadline"]
            while database_now(observer) <= original["deadline"]:
                time.sleep(0.025)
            assert not future.done()
            lock.commit()
            refused("stale-acquisition", future.result, timeout=5)
        assert state(database, case) == before
        assert lease(database, case, "task") == original
