"""Invocation contracts through the public HTTP service and CLI."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from test_completion import submission
from test_definitions import arguments
from test_integration import TOKENS, cli, database, service  # noqa: F401
from test_workflow import connect, counts, origin, refused, setup_case, wire_call

from bpim.client import Client


@pytest.mark.parametrize("target", ["issue-graph", "process"])
@pytest.mark.parametrize(
    "file,fmt", [("checks.toml", "beads-toml"), ("checks.edn", "beads-edn")]
)
def test_join(database, target, file, fmt):  # noqa: F811
    base = origin()
    with Client(base, TOKENS["alice"]) as owner, Client(base, TOKENS["bob"]) as worker:
        with service(database, base, fail_request="rollback"):
            case, plan, _, _ = setup_case(owner)
            definition = owner.publish_definition(
                case, "publish", **arguments(file, fmt)
            )
            args = {
                "definition": definition,
                "plan": plan,
                "target": target,
                "bindings": {"repo": "one"},
            }
            before = counts(database, case)
            refused(
                "temporarily-unavailable",
                owner.invoke_definition,
                case,
                "rollback",
                status=503,
                **args,
            )
            assert counts(database, case) == before
            with ThreadPoolExecutor(2) as pool:
                a, b = pool.map(
                    lambda _: owner.invoke_definition(case, "same", **args), range(2)
                )
            assert a == b
            second = cli(
                base,
                "alice",
                "workflow",
                case["id"],
                "invoke-definition",
                "--generation",
                str(case["generation"]),
                "--request-id",
                "second",
                data={**args, "bindings": {"repo": "two"}},
            )
            assert a["invocation"] != second["invocation"]
            assert a["template"] == second["template"]
            template = second_run = None
            if target == "process":
                template = owner.show(case, a["template"])
                assert template["body"]["graph"]["steps"][0]["title"] == "Lint {{repo}}"
                assert a["run"] != second["run"]
                second_run = owner.show(case, second["run"])
            steps = a["steps"]
            pins = {name: step["occurrence"] for name, step in steps.items()}
            report = owner.show(case, pins["report"])["body"]
            assert {
                owner.show(case, ref)["body"]["prerequisite"]
                for ref in report["dependencies"]
            } == {pins["lint"]["id"], pins["test"]["id"]}
            for ref in report["dependencies"]:
                assert (
                    owner.show(case, ref)["body"]["dependent"] == pins["report"]["id"]
                )
            assert (
                owner.show(case, steps["lint"]["input"])["body"]["step"]["title"]
                == "Lint one"
            )
            assert (
                pins["lint"] in worker.ready(case)["ready"]
                and pins["test"] in worker.ready(case)["ready"]
            )
            refused("not-ready", worker.claim, case, "blocked", pins["report"], 60)
            legacy = owner.create_occurrence(case, "legacy", "legacy", plan, [], [])
            prior = counts(database, case)
            # The Core scoped read surface remains closed to raw writes.
            assert (
                owner.http.put(
                    case["address"] + pins["lint"]["id"], json={"state": "completed"}
                ).status_code
                == 405
            )
            refused(
                "invalid-parameter",
                owner.put_revision,
                case,
                "rewrite-bound",
                steps["lint"]["input"]["id"],
                "input",
                {},
                status=400,
            )
            refused(
                "resource-conflict",
                owner.put_revision,
                case,
                "rewrite-work",
                pins["lint"]["id"],
                "input",
                {},
            )
            for dependent, prerequisite in [
                (legacy, pins["lint"]),
                (pins["lint"], legacy),
            ]:
                refused(
                    "generated-topology-sealed",
                    owner.add_dependency,
                    case,
                    "seal",
                    dependent["id"],
                    prerequisite["id"],
                )
            assert counts(database, case) == prior
            for name in ("lint", "test"):
                grant = worker.claim(case, f"claim-{name}", pins[name], 60)
                result = worker.complete(
                    case,
                    f"complete-{name}",
                    pins[name]["id"],
                    grant,
                    submission([steps[name]["input"]]),
                )
                assert (
                    owner.show(case, result["outcome"])["body"]["dispatch"][
                        "definition"
                    ]
                    == definition
                )
                if name == "lint":
                    refused(
                        "not-ready",
                        worker.claim,
                        case,
                        "still-blocked",
                        pins["report"],
                        60,
                    )
            assert worker.ready(case)["ready"].count(pins["report"]) == 1
            assert worker.ready(case)["ready"].count(pins["report"]) == 1
            with ThreadPoolExecutor(2) as pool:
                claims = list(
                    pool.map(
                        lambda key: wire_call(
                            base,
                            "bob",
                            case,
                            "claim",
                            key,
                            {"occurrence": pins["report"], "duration_seconds": 60},
                        ),
                        ["join-one", "join-two"],
                    )
                )
            assert sorted(response.status_code for response in claims) == [200, 409]
            grant = next(
                response.json() for response in claims if response.status_code == 200
            )
            worker.complete(
                case, "join-done", pins["report"]["id"], grant, submission()
            )
            if target == "process":
                assert owner.show(case, {"id": second["run"]["id"]}) == second_run
                assert owner.show(case, a["template"]) == template
                assert (
                    owner.show(case, {"id": a["run"]["id"]})["body"]["steps"]["test"][
                        "state"
                    ]
                    == "completed"
                )
            for failure in ("lint", "test"):
                failed = owner.invoke_definition(case, f"fail-{failure}", **args)
                for name in ("lint", "test"):
                    pin = failed["steps"][name]["occurrence"]
                    grant = worker.claim(case, f"claim-{failure}-{name}", pin, 60)
                    worker.complete(
                        case,
                        f"done-{failure}-{name}",
                        pin["id"],
                        grant,
                        submission(verdict="failed" if name == failure else "passed"),
                    )
                pin = failed["steps"]["report"]["occurrence"]
                assert pin not in worker.ready(case)["ready"]
                refused("not-ready", worker.claim, case, f"blocked-{failure}", pin, 60)
            new = owner.publish_definition(
                case, "new", **arguments(file, fmt, source_id="B")
            )
            assert new != definition
            with ThreadPoolExecutor(2) as pool:
                fresh, fresh_parallel = list(
                    pool.map(
                        lambda key: owner.invoke_definition(
                            case, key, **{**args, "definition": new}
                        ),
                        ["new-invoke", "parallel-new"],
                    )
                )
            assert fresh["invocation"] != fresh_parallel["invocation"]
            assert fresh["template"] == fresh_parallel["template"]
            historical = owner.invoke_definition(case, "historical", **args)
            assert historical["template"] == a["template"]
            if target == "process":
                assert fresh["template"] != a["template"]
            prior = counts(database, case)
        with service(database, base):
            assert (
                owner.invoke_definition(
                    case,
                    "same",
                    **{**args, "definition": {**definition, "scope": case["address"]}},
                )
                == a
            )
            assert counts(database, case) == prior
            refused(
                "request-conflict",
                owner.invoke_definition,
                case,
                "same",
                **{**args, "bindings": {"repo": "different"}},
            )
            assert counts(database, case) == prior
            assert (
                owner.invoke_definition(case, "rollback", **args)["invocation"]
                != a["invocation"]
            )


@pytest.mark.parametrize("target", ["issue-graph", "process"])
def test_native_and_defaults(database, target):  # noqa: F811
    base = origin()
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        case, plan, _, _ = setup_case(owner)
        for file in ("linear.pim.edn", "momotron-adapted.edn"):
            args = arguments(file, "pim-process-edn", name="native")
            if file == "linear.pim.edn":
                args["source"] = args["source"].replace("Lint (literal)", "{{repo}}")
            definition = owner.publish_definition(case, file, **args)
            ack = owner.invoke_definition(
                case, f"invoke-{file}", definition, plan, target, {}
            )
            graph = owner.get_definition(case, definition)["body"]["graph"]
            for step in graph["steps"]:
                assert (
                    owner.show(case, ack["steps"][step["id"]]["input"])["body"]["step"]
                    == step
                )
            if target == "process":
                assert owner.show(case, ack["template"])["body"]["graph"] == graph
            with Client(base, TOKENS["bob"]) as worker:
                for step in graph["steps"]:
                    work = ack["steps"][step["id"]]
                    pin = work["occurrence"]
                    assert pin in worker.ready(case)["ready"]
                    grant = worker.claim(case, f"{file}-{step['id']}-claim", pin, 60)
                    worker.complete(
                        case,
                        f"{file}-{step['id']}-done",
                        pin["id"],
                        grant,
                        submission([work["input"]]),
                    )
            if "repo" in graph["parameters"]:
                refused(
                    "request-conflict",
                    owner.invoke_definition,
                    case,
                    f"invoke-{file}",
                    definition,
                    plan,
                    target,
                    {"repo": ""},
                )
                explicit = owner.invoke_definition(
                    case, f"explicit-{file}", definition, plan, target, {"repo": ""}
                )
                assert explicit["template"] == ack["template"]
                assert explicit["invocation"] != ack["invocation"]
                nonempty = owner.invoke_definition(
                    case,
                    f"literal-{file}",
                    definition,
                    plan,
                    target,
                    {"repo": "different"},
                )
                assert (
                    owner.show(case, nonempty["steps"]["lint"]["input"])["body"][
                        "step"
                    ]["title"]
                    == "{{repo}}"
                )


@pytest.mark.parametrize("target", ["issue-graph", "process"])
def test_managed_invocation(database, monkeypatch, target):  # noqa: F811
    monkeypatch.setenv("BPIM_HUMANS", '["dave"]')
    base = origin()
    with (
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as worker,
        Client(base, TOKENS["dave"]) as human,
    ):
        with service(database, base):
            case, _, _, _ = setup_case(owner)
            v1 = owner.publish_definition(
                case, "v1", **arguments("checks.toml", "beads-toml")
            )
            v2 = owner.publish_definition(
                case, "v2", **arguments("checks.toml", "beads-toml", source_id="B")
            )
            a = owner.put_revision(case, "A", "plan", "plan", {"formula_pins": [v1]})
            legacy = owner.create_occurrence(case, "legacy", "legacy", a, [], [])
            active = owner.configure_policy(
                case,
                "configure",
                {"review": {"required": True, "approvers": ["dave"]}},
                "review",
                a,
            )["active"]
            b = owner.put_revision(case, "B", "plan", "plan", {"formula_pins": [v2]})
            proposal = owner.propose_plan(case, "propose", active, b)["proposal"]
            bindings = {"repo": "A"}
            before = counts(database, case)
            refused(
                "plan-not-active",
                owner.invoke_definition,
                case,
                "draft",
                v2,
                b,
                target,
                bindings,
            )
            refused(
                "formula-not-authorized",
                owner.invoke_definition,
                case,
                "wrong-edition",
                v2,
                a,
                target,
                bindings,
            )
            refused(
                "owner-required",
                worker.invoke_definition,
                case,
                "worker",
                v1,
                a,
                target,
                bindings,
                status=403,
            )
            assert counts(database, case) == before
            rejected = human.decide_plan(case, "reject", proposal, active, "reject")
            assert rejected["active"] == active
            refused(
                "plan-not-active",
                owner.invoke_definition,
                case,
                "rejected",
                v2,
                b,
                target,
                bindings,
            )
            b = owner.put_revision(
                case, "B-revised", "plan", "plan", {"formula_pins": [v2], "revision": 2}
            )
            legacy_grant = worker.claim(case, "legacy-claim", legacy, 120)
            pending = worker.complete(
                case,
                "amend",
                legacy["id"],
                legacy_grant,
                submission(
                    verdict="failed",
                    amendment={"plan": b, "fix": "new-fix", "retest": "new-retest"},
                ),
            )
            proposal = pending["proposal"]
            refused(
                "plan-not-active",
                owner.invoke_definition,
                case,
                "pending-amendment",
                v2,
                b,
                target,
                bindings,
            )
            ack = owner.invoke_definition(case, "A-invoke", v1, a, target, bindings)
            spare = owner.invoke_definition(case, "spare", v1, a, target, bindings)[
                "steps"
            ]["lint"]["occurrence"]
            assert spare in worker.ready(case)["ready"]
            grants = {
                name: worker.claim(
                    case, f"claim-{name}", ack["steps"][name]["occurrence"], 120
                )
                for name in ("lint", "test")
            }
            human.decide_plan(case, "approve", proposal, active, "approve")
            before = counts(database, case)
        with service(database, base):
            assert (
                owner.invoke_definition(case, "A-invoke", v1, a, target, bindings)
                == ack
            )
            assert counts(database, case) == before
            refused(
                "plan-not-active",
                owner.invoke_definition,
                case,
                "new-A",
                v1,
                a,
                target,
                bindings,
            )
            refused(
                "formula-not-authorized",
                owner.invoke_definition,
                case,
                "new-B-v1",
                v1,
                b,
                target,
                bindings,
            )
            assert spare not in worker.ready(case)["ready"]
            refused("not-ready", worker.claim, case, "old-root", spare, 60)
            refused(
                "stale-base",
                worker.complete,
                case,
                "stale-amendment",
                ack["steps"]["test"]["occurrence"]["id"],
                grants["test"],
                submission(
                    verdict="failed",
                    amendment={"plan": b, "fix": "fix", "retest": "retest"},
                ),
            )
            assert counts(database, case) == before
            outcome = worker.complete(
                case,
                "old-pass",
                ack["steps"]["lint"]["occurrence"]["id"],
                grants["lint"],
                submission(),
            )
            assert (
                owner.show(case, outcome["outcome"])["body"]["dispatch"]["definition"]
                == v1
            )
            assert (
                owner.invoke_definition(case, "new-B", v2, b, target, bindings)[
                    "invocation"
                ]
                != ack["invocation"]
            )


@pytest.mark.parametrize("target", ["issue-graph", "process"])
def test_size_and_races(database, target):  # noqa: F811
    base = origin()
    with Client(base, TOKENS["alice"]) as owner:
        with service(database, base):
            case, plan, _, _ = setup_case(owner)
            a = arguments("checks.toml", "beads-toml")
            a["source"] = (
                a["source"]
                .replace(
                    "required = true",
                    'required = true\n[vars.other]\ndefault = "different"',
                )
                .replace("Lint {{repo}}", "{{repo}}" * 12)
                .replace('id = "report"', 'id = "report"\ndescription = "{{repo}}"')
            )
            definition = owner.publish_definition(case, "publish", **a)
            args = {
                "definition": definition,
                "plan": plan,
                "target": target,
                "bindings": {"repo": "x" * 100000},
            }
            before = counts(database, case)
            refused(
                "invalid-definition",
                owner.invoke_definition,
                case,
                "too-large",
                status=400,
                **args,
            )
            assert counts(database, case) == before
            args["bindings"] = {"repo": "{{other}}"}
            invalid = {
                **a,
                "source": a["source"]
                + '\n[[steps]]\nid = "late"\ntitle = "{{undeclared}}"',
            }
            refused(
                "invalid-definition",
                owner.publish_definition,
                case,
                "invalid-late",
                status=400,
                **invalid,
            )
            for invalid_bindings in ({}, {"repo": "x", "unknown": "x"}):
                refused(
                    "invalid-definition",
                    owner.invoke_definition,
                    case,
                    "invalid-bindings",
                    status=400,
                    **{**args, "bindings": invalid_bindings},
                )
            for invalid_args in (
                {**args, "bindings": {"repo": 1}},
                {**args, "target": "unknown"},
                {**args, "graph": {}},
                {**args, "definition": {"id": definition["id"]}},
            ):
                refused(
                    "invalid-parameter",
                    owner.workflow,
                    case,
                    "invoke-definition",
                    "bad-wire",
                    status=400,
                    **invalid_args,
                )
            refused(
                "stale-generation",
                owner.invoke_definition,
                {**case, "generation": case["generation"] + 1},
                "stale",
                **args,
            )
            assert counts(database, case) == before
            other_case = owner.create("other", "Other case")
            owner.grant_worker(other_case, "grant", "bob")
            other_plan = owner.put_revision(other_case, "plan", "plan", "plan", {})
            other_definition = owner.publish_definition(other_case, "publish", **a)
            other_ack = owner.invoke_definition(
                other_case,
                "other",
                other_definition,
                other_plan,
                target,
                {"repo": "other"},
            )
            other_before = counts(database, other_case)
            refused(
                "resource-not-found",
                owner.invoke_definition,
                case,
                "foreign",
                status=404,
                **{
                    **args,
                    "definition": {**other_definition, "scope": other_case["address"]},
                },
            )
            refused(
                "resource-not-found",
                owner.invoke_definition,
                case,
                "foreign-plan",
                status=404,
                **{**args, "plan": other_plan},
            )
            refused(
                "resource-not-found",
                owner.invoke_definition,
                case,
                "wrong-kind",
                status=404,
                **{**args, "definition": plan},
            )
            assert counts(database, case) == before
            with ThreadPoolExecutor(2) as pool:
                results = list(
                    pool.map(
                        lambda value: wire_call(
                            base,
                            "alice",
                            case,
                            "invoke-definition",
                            "race",
                            {**args, "bindings": {"repo": value}},
                        ),
                        ["one", "two"],
                    )
                )
            assert sorted(response.status_code for response in results) == [200, 409]
            winner = next(
                response.json() for response in results if response.status_code == 200
            )
            value = owner.show(case, winner["invocation"])["body"]["bindings"][
                "supplied"
            ]
            assert (
                owner.invoke_definition(case, "race", **{**args, "bindings": value})
                == winner
            )
            after = counts(database, case)
            assert after["receipts"] == before["receipts"] + 1
            expected_resources = 11 if target == "process" else 9
            assert after["resources"] == before["resources"] + expected_resources
            assert after["revisions"] == before["revisions"] + expected_resources
            prior = after
            for changed in (
                {
                    **args,
                    "target": "process" if target == "issue-graph" else "issue-graph",
                },
                {**args, "plan": {**plan, "rev": "different"}},
                {**args, "definition": {**definition, "rev": "different"}},
            ):
                refused(
                    "request-conflict", owner.invoke_definition, case, "race", **changed
                )
            assert counts(database, case) == prior
            with ThreadPoolExecutor(2) as pool:
                first, second = list(
                    pool.map(
                        lambda key: owner.invoke_definition(case, key, **args),
                        ["first", "second"],
                    )
                )
            assert first["invocation"] != second["invocation"]
            assert first["template"] == second["template"] == winner["template"]
            assert (
                owner.show(case, first["steps"]["lint"]["input"])["body"]["step"][
                    "title"
                ]
                == "{{other}}" * 12
            )
            assert (
                owner.show(case, first["steps"]["report"]["input"])["body"]["step"][
                    "description"
                ]
                == "{{other}}"
            )
            response = wire_call(base, "alice", case, "invoke-definition", "lost", args)
            assert response.status_code == 200
            # The invoking client discards the successful response. The persisted receipt
            # is the independent oracle for the post-restart retry.
            del response
            with connect(database) as conn:
                receipt = conn.execute(
                    "SELECT result FROM bpim_registry.workflow_request WHERE case_id = %s AND operation = 'invoke-definition' AND request_id = 'lost'",
                    (case["id"],),
                ).fetchone()
                assert receipt is not None
                expected = receipt["result"]
            before = counts(database, case)
        with service(database, base):
            assert owner.invoke_definition(case, "lost", **args) == expected
            assert counts(database, case) == before
            assert counts(database, other_case) == other_before
            with Client(base, TOKENS["bob"]) as worker:
                assert (
                    other_ack["steps"]["lint"]["occurrence"]
                    in worker.ready(other_case)["ready"]
                )
