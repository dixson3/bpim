"""Run a real failing integration fixture, amend its plan and verify the fix over HTTP.

Requires a running bpim service configured with example-owner, example-worker and
example-reviewer principals, and BPIM_HUMANS containing example-reviewer. Supply
credentials in the environment as documented in README.md.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from bpim.client import Client


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True).strip()


def commit(path, value):
    (path / "integration.py").write_text(f"assert {value} == 42\n")
    git(path, "add", "integration.py")
    git(
        path,
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        f"Integration value {value}",
    )
    return git(path, "rev-parse", "HEAD")


def test_submission(path, commit_id, amendment=None):
    assert git(path, "rev-parse", "HEAD") == commit_id
    assert not git(path, "status", "--porcelain")
    command = [sys.executable, "integration.py"]
    result = subprocess.run(
        command,
        cwd=path,
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "verdict": "passed" if result.returncode == 0 else "failed",
        "commit": commit_id,
        "evidence": {
            "command": command,
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        },
        "refs": [],
        "amendment": amendment,
    }


def main():
    base = os.environ.get("BPIM_BASE_URL", "http://127.0.0.1:8000")
    with (
        TemporaryDirectory(prefix="bpim-example-") as directory,
        Client(base, os.environ["BPIM_EXAMPLE_OWNER_TOKEN"]) as owner,
        Client(base, os.environ["BPIM_EXAMPLE_WORKER_TOKEN"]) as worker,
        Client(base, os.environ["BPIM_EXAMPLE_REVIEWER_TOKEN"]) as reviewer,
    ):
        path = Path(directory)
        git(path, "init", "-q")
        git(path, "config", "user.name", "bpim example")
        git(path, "config", "user.email", "bpim-example@example.invalid")
        tested_commit = commit(path, 41)
        case = owner.create(str(uuid4()), "Integration failure and retest example")
        owner.grant_worker(case, "grant-worker", "example-worker")
        policy = owner.configure_policy(
            case,
            "policy",
            {
                "review": {"required": True, "approvers": ["example-reviewer"]},
            },
            "review",
        )
        plan = owner.put_revision(case, "plan-1", "plan", "plan", {"steps": ["test"]})
        initial = owner.propose_plan(case, "initial", policy["active"], plan)
        reviewer.decide_plan(
            case, "approve-initial", initial["proposal"], initial["active"], "approve"
        )
        task = owner.create_occurrence(case, "test", "test", plan, [], [])
        grant = worker.claim(case, "claim-test", task, 60)
        next_plan = owner.put_revision(
            case, "plan-2", "plan", "plan", {"steps": ["fix", "retest"]}
        )
        failed = test_submission(
            path, tested_commit, {"plan": next_plan, "fix": "fix", "retest": "retest"}
        )
        assert failed["verdict"] == "failed"
        failure = worker.complete(case, "submit-failure", "test", grant, failed)
        assert (
            worker.complete(case, "recover-failure", "test", grant, failed) == failure
        )
        assert worker.ready(case)["ready"] == []
        approval = reviewer.decide_plan(
            case, "approve-amendment", failure["proposal"], failure["active"], "approve"
        )
        ready = worker.ready(case)["ready"]
        assert [item["id"] for item in ready] == ["fix"]
        fix_grant = worker.claim(case, "claim-fix", ready[0], 60)
        fixed_commit = commit(path, 42)
        assert fixed_commit != tested_commit
        fix = worker.complete(
            case,
            "submit-fix",
            "fix",
            fix_grant,
            {
                "verdict": "passed",
                "commit": fixed_commit,
                "evidence": {
                    "change": "Set integration value to 42",
                    "commit": fixed_commit,
                },
                "refs": [],
                "amendment": None,
            },
        )
        ready = worker.ready(case)["ready"]
        assert [item["id"] for item in ready] == ["retest"]
        retest_grant = worker.claim(case, "claim-retest", ready[0], 60)
        snapshot = worker.show(case, retest_grant["attempt"])["body"]
        assert snapshot["expected_commit"] == fixed_commit
        assert snapshot["fix_outcome"] == fix["outcome"]
        passed = test_submission(path, fixed_commit)
        assert passed["verdict"] == "passed"
        retest = worker.complete(case, "submit-retest", "retest", retest_grant, passed)
        assert worker.show(case, failure["evidence"])["body"]["commit"] == tested_commit
        assert worker.show(case, retest["evidence"])["body"]["commit"] == fixed_commit
        print(
            json.dumps(
                {
                    "case": case,
                    "failed_commit": tested_commit,
                    "fixed_commit": fixed_commit,
                    "failure": failure,
                    "approval": approval,
                    "retest": retest,
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
