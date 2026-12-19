"""Definition profile tests using the installed HTTP service."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from test_integration import TOKENS, cli, database, service  # noqa: F401
from test_workflow import counts, origin, refused, setup_case, wire_call

from bpim.client import Client
from bpim.definitions import DefinitionError, validate_definition

FIXTURES = Path(__file__).parent / "fixtures" / "definitions"


def arguments(file, format, source_id="A", name="checks"):
    return {
        "name": name,
        "source_id": source_id,
        "format": format,
        "source": (FIXTURES / file).read_bytes().decode(),
    }


def test_profile_parity(database):  # noqa: F811
    base = origin()
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        case = owner.create("case", "Definitions")
        before = counts(database, case)
        a = arguments("checks.toml", "beads-toml")
        b = arguments("checks.edn", "beads-edn")
        first = owner.validate_definition(case, **a)
        second = owner.validate_definition(case, **b)
        assert first["graph"] == second["graph"]
        assert {s["id"]: s["needs"] for s in first["graph"]["steps"]} == {
            "lint": [],
            "test": [],
            "report": ["lint", "test"],
        }
        assert first["graph"]["parameters"]["repo"]["uses"] == [
            "lint.title",
            "test.title",
            "report.title",
        ]
        assert first["digest"] != second["digest"]
        assert counts(database, case) == before
        for key, args in [("a", a), ("b", b)]:
            pin = owner.publish_definition(case, key, **args)
            body = owner.get_definition(case, pin)["body"]
            assert body == owner.validate_definition(case, **args)
            assert body["source"] == args["source"]
        graphs = []
        for file, fmt in [
            ("linear.toml", "beads-toml"),
            ("linear.edn", "beads-edn"),
            ("linear.pim.edn", "pim-process-edn"),
        ]:
            args = arguments(file, fmt, name="linear")
            pin = owner.publish_definition(case, fmt, **args)
            body = owner.get_definition(case, pin)["body"]
            assert body == owner.validate_definition(case, **args)
            assert body["graph"]["parameters"]["repo"]["default"] == ""
            graphs.append(body["graph"])
        assert graphs[0]["steps"] == graphs[1]["steps"] == graphs[2]["steps"]
        assert graphs[2]["provenance"]["flows"][1] == {
            "id": "f2",
            "from": "lint",
            "to": "test",
        }
        original = arguments("momotron-original.edn", "pim-process-edn")
        refused(
            "invalid-definition",
            owner.validate_definition,
            case,
            status=400,
            **original,
        )
        amended = arguments("momotron-adapted.edn", "pim-process-edn")
        pin = owner.publish_definition(case, "adapted", **amended)
        assert owner.get_definition(case, pin)["body"]["source"] == amended["source"]
        cli_pin = cli(
            base,
            "alice",
            "workflow",
            case["id"],
            "publish-definition",
            "--generation",
            str(case["generation"]),
            "--request-id",
            "cli",
            data=amended,
        )
        assert cli_pin == pin
        assert cli(
            base, "alice", "show", case["id"], pin["id"], "--revision", pin["rev"]
        ) == owner.get_definition(case, pin)
        response = owner.http.get(
            case["address"] + pin["id"], params={"revision": pin["rev"]}
        )
        assert response.headers["ETag"] == f'"{pin["rev"]}"'
        assert response.headers["BDP-Revision"] and response.headers["BDP-Cause"]


def test_editions(database):  # noqa: F811
    base = origin()
    a = arguments("checks.toml", "beads-toml")
    b = {**a, "source_id": "B"}
    crlf = {**a, "source": a["source"].replace("\n", "\r\n")}
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        case = owner.create("case", "Editions")
        initial = counts(database, case)
        p1 = owner.publish_definition(case, "a", **a)
        p2 = owner.publish_definition(case, "b", **b)
        assert p1 != p2
        assert (
            owner.get_definition(case, p1)["body"]["digest"]
            == owner.get_definition(case, p2)["body"]["digest"]
        )
        assert counts(database, case)["revisions"] == initial["revisions"] + 2
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        assert owner.publish_definition(case, "a", **a) == p1
        assert owner.publish_definition(case, "reload-a", **a) == p1
        assert owner.show(case, {"id": p1["id"]})["id"] == p2
        assert counts(database, case)["revisions"] == initial["revisions"] + 2
        p3 = owner.publish_definition(case, "crlf", **crlf)
        assert p3 != p1
        assert (
            owner.get_definition(case, p3)["body"]["graph"]
            == owner.get_definition(case, p1)["body"]["graph"]
        )
        assert (
            owner.get_definition(case, p3)["body"]["digest"]
            != owner.get_definition(case, p1)["body"]["digest"]
        )
        assert owner.get_definition(case, p3)["body"]["source"] == crlf["source"]
        assert owner.get_definition(case, p1)["body"]["source"] == a["source"]
        assert owner.publish_definition(case, "reload-a-again", **a) == p1
        assert owner.show(case, {"id": p1["id"]})["id"] == p3
        alternate = owner.publish_definition(
            case, "alternate", **{**a, "name": "other"}
        )
        assert alternate["id"] != p1["id"]
        assert owner.get_definition(case, alternate)["body"]["source"] == a["source"]
        owner.grant_worker(case, "grant", "bob")
        with Client(base, TOKENS["bob"]) as worker:
            assert worker.get_definition(case, p1)["id"] == p1
            refused(
                "owner-required",
                worker.publish_definition,
                case,
                "worker",
                status=403,
                **a,
            )
        before = counts(database, case)
        refused(
            "stale-generation",
            owner.publish_definition,
            {**case, "generation": case["generation"] + 1},
            "a",
            status=409,
            **a,
        )
        refused(
            "request-conflict", owner.publish_definition, case, "a", status=409, **b
        )
        assert counts(database, case) == before

    new = {**a, "source_id": "failure"}
    with service(database, base, "fail"), Client(base, TOKENS["alice"]) as owner:
        refused(
            "temporarily-unavailable",
            owner.publish_definition,
            case,
            "fail",
            status=503,
            **new,
        )
        assert counts(database, case) == before
        assert owner.show(case, {"id": p1["id"]})["id"] == p3
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        pin = owner.publish_definition(case, "fail", **new)
        assert owner.publish_definition(case, "fail", **new) == pin
        assert counts(database, case)["revisions"] == before["revisions"] + 1
        assert counts(database, case)["receipts"] == before["receipts"] + 1

        def publish(key, args):
            return wire_call(base, "alice", case, "publish-definition", key, args)

        before_races = counts(database, case)
        with ThreadPoolExecutor(max_workers=2) as pool:
            same = {**a, "source_id": "race"}
            results = list(pool.map(lambda key: publish(key, same), ["race1", "race2"]))
            assert all(r.status_code == 200 for r in results)
            assert results[0].json() == results[1].json()
            assert counts(database, case)["revisions"] == before_races["revisions"] + 1
            assert counts(database, case)["receipts"] == before_races["receipts"] + 2
            results = list(
                pool.map(
                    lambda label: publish("conflict", {**a, "source_id": label}),
                    ["X", "Y"],
                )
            )
            assert sorted(r.status_code for r in results) == [200, 409]
            assert counts(database, case)["revisions"] == before_races["revisions"] + 2
            assert counts(database, case)["receipts"] == before_races["receipts"] + 3
            results = list(
                pool.map(
                    lambda label: publish(label, {**a, "source_id": label}), ["C", "D"]
                )
            )
            assert all(r.status_code == 200 for r in results)
            for r in results:
                assert owner.get_definition(case, r.json())["id"] == r.json()
            assert counts(database, case)["revisions"] == before_races["revisions"] + 4
            assert counts(database, case)["receipts"] == before_races["receipts"] + 5


def test_rejections_and_managed_case(database, monkeypatch):  # noqa: F811
    monkeypatch.setenv("BPIM_HUMANS", '["dave"]')
    base = origin()
    with (
        service(database, base),
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as worker,
        Client(base, TOKENS["dave"]) as human,
    ):
        case, plan, input_ref, guidance = setup_case(owner)
        owner.create_occurrence(case, "occ", "task", plan, [input_ref], [guidance])
        configured = owner.configure_policy(
            case,
            "policy",
            {"review": {"required": True, "approvers": ["dave"]}},
            "review",
            plan,
        )
        draft = owner.put_revision(case, "draft", "plan", "plan", {"steps": ["draft"]})
        pending = owner.propose_plan(case, "pending", configured["active"], draft)
        active = owner.show(case, {"id": "workflow/active-plan"})
        proposal = owner.show(case, pending["proposal"])
        before = counts(database, case)
        ready = worker.ready(case)
        a = arguments("checks.toml", "beads-toml")
        original = arguments("momotron-original.edn", "pim-process-edn")
        only_outputs = {
            **original,
            "source": original["source"].replace(
                "\n                :accepts {:summary {:type :string :required true} :artifacts {:type :array}}",
                "",
            ),
        }
        invalid = [
            (original, "accepts"),
            (only_outputs, "outputs"),
            (arguments("parallel-explicit.edn", "pim-process-edn"), "unsupported-form"),
            (
                arguments("parallel-implicit.edn", "pim-process-edn"),
                "unsupported-parallelism",
            ),
            (arguments("namespace-lock.edn", "pim-process-edn"), "invalid-namespace"),
            ({**a, "source": a["source"] + "\nunknown = nan"}, "nonfinite-number"),
            ({**a, "source": a["source"] + "\nunknown = inf"}, "nonfinite-number"),
            (
                {**a, "source": a["source"] + "\nchildren = [{id='nested'}]"},
                "unknown-field",
            ),
            (
                {**a, "source": a["source"].replace("version = 1", "version = 2")},
                "unsupported-version",
            ),
            (
                {
                    **a,
                    "source": a["source"].replace(
                        "required = true", 'required = true\ndefault = ""'
                    ),
                },
                "required-or-default",
            ),
            ({**a, "format": "unknown"}, "unsupported-format"),
            ({**a, "source": "x" * (256 * 1024 + 1)}, "size-limit"),
            ({**a, "source": a["source"] + "\x00"}, "invalid-text"),
            ({**a, "graph": {}}, "invalid-arguments"),
        ]
        for i, (args, cause) in enumerate(invalid):
            validation = owner.http.post(
                f"{base}/bpim/v1/casefiles/{case['id']}/definitions/validate",
                json={**args, "generation": case["generation"]},
            )
            publication = wire_call(
                base, "alice", case, "publish-definition", f"invalid-{i}", args
            )
            for response in (validation, publication):
                assert response.status_code == 400, response.text
                assert response.json()["code"] == "invalid-definition"
                assert response.json()["field"]
                assert cause in response.json()["cause"]
            assert counts(database, case) == before
            assert worker.ready(case) == ready
        refused("owner-required", human.validate_definition, case, status=403, **a)
        refused("owner-required", worker.validate_definition, case, status=403, **a)
        refused(
            "stale-generation",
            owner.validate_definition,
            {**case, "generation": 2},
            status=409,
            **a,
        )
        assert counts(database, case) == before
        pin = owner.publish_definition(case, "publish", **a)
        assert human.get_definition(case, pin)["id"] == pin
        assert human.definition_profile(case)["scope"] == case["address"]
        assert owner.show(case, {"id": "workflow/active-plan"}) == active
        assert owner.show(case, pending["proposal"]) == proposal
        assert worker.ready(case) == ready
        other = owner.create("other", "Other case")
        other_pin = owner.publish_definition(other, "publish", **a)
        assert owner.get_definition(other, other_pin)["id"] == other_pin
        with pytest.raises(ValueError, match="outside"):
            owner.get_definition(case, {**other_pin, "scope": other["address"]})
        with pytest.raises(ValueError, match="required"):
            owner.get_definition(case, {"id": pin["id"]})
        with Client(base, TOKENS["carol"]) as outsider:
            refused(
                "resource-not-found",
                outsider.get_definition,
                other,
                other_pin,
                status=404,
            )
            refused(
                "resource-not-found", outsider.definition_profile, other, status=404
            )
        assert (
            wire_call(
                base,
                "alice",
                case,
                "put-revision",
                "overwrite",
                {"id": pin["id"], "kind": "plan", "body": {}},
            ).status_code
            == 400
        )
        assert owner.get_definition(case, pin)["id"] == pin


@pytest.mark.parametrize(
    "source",
    [
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a" :children []}]}',
        '{:formula "x" :formula "y" :version 1 :type "workflow" :steps []}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a"}]} {}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title #tag "a"}]}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "{{missing}}"}]}',
        '{:formula "x" :version 1 :type "workflow" :vars {"x" {:required true :default ""}} :steps [{:id "a" :title "a"}]}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a" :needs ["b"]} {:id "b" :title "b" :needs ["a"]}]}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a"} {:id "a" :title "b"}]}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a" :needs ["b" "b"]} {:id "b" :title "b"}]}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a" :needs ["b"]}]}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id :a :title "a"}]}',
        '{:formula "x" :version 1 :type "workflow" :steps ({:id "a" :title "a"})}',
        '{:formula "x" :version 1 :type "workflow" :steps [{"id" "a" :title "a"}]}',
        '{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "a" :extra '
        + "[" * 34
        + "]" * 34
        + "}]}",
        r'{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "\u0000"}]}',
        r'{:formula "x" :version 1 :type "workflow" :steps [{:id "a" :title "\uD800"}]}',
    ],
)
def test_invalid_edn(source):
    with pytest.raises(DefinitionError):
        validate_definition(
            {"name": "x", "source_id": "x", "format": "beads-edn", "source": source}
        )


def test_unknown_capability():
    methods = []
    with Client("http://example.test", "secret") as client:

        def handler(request):
            methods.append(request.method)
            return httpx.Response(
                200,
                json={"profile": "future", "scope": "http://example.test/scopes/x/"},
            )

        client.http.close()
        client.http = httpx.Client(transport=httpx.MockTransport(handler))
        with pytest.raises(ValueError, match="capability"):
            client.publish_definition(
                {
                    "id": "x",
                    "address": "http://example.test/scopes/x/",
                    "generation": 1,
                },
                "key",
                **arguments("checks.toml", "beads-toml"),
            )
    assert methods == ["GET"]
