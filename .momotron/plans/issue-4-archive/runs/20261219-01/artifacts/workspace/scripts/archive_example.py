"""Exercise a sealed Casefile archive on two disposable PostgreSQL 16 providers.

From the checkout: uv run --locked python scripts/archive_example.py
Requires Podman and its postgres:16-alpine image (pulled on demand). The example
uses scripts/postgres, the installed bpim console scripts and public HTTP clients.
It prints only timings, counts, environment details and verified outcomes. All
credentials, evidence, packages and receipt values belong to this disposable run.
"""

import base64
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter, sleep
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import psycopg
from cryptography.fernet import Fernet
from psycopg.conninfo import make_conninfo

from bpim.client import Client

ROOT = Path(__file__).resolve().parents[1]
OWNER, WORKER, REVIEWER = "example-owner", "example-worker", "example-reviewer"
OTHER_HUMAN, OUTSIDER = "example-other-human", "example-outsider"
HUMANS = [REVIEWER, OTHER_HUMAN]
PRINCIPALS = {"owner": OWNER, "workers": [WORKER], "humans": [REVIEWER]}
TITLE = "Archive example"
BINARY_EVIDENCE = b"\x00\xff\x07\x91\x00\x02"
PURGED = {
    "bpim_scopes." + table
    for table in (
        "scope_counter",
        "resource",
        "resource_revision",
        "direct_revision",
        "journal",
        "lease",
        "historical_lease",
        "completion",
        "blob",
    )
} | {"bpim_registry.worker", "bpim_registry.workflow_request"}
RETAINED = {
    "bpim_scopes.scope",
    "bpim_registry.casefile",
    "bpim_registry.create_request",
    "bpim_registry.lifecycle_request",
    "bpim_registry.archive_catalog",
    "bpim_registry.restore_verification",
    "bpim_registry.retirement_intent",
}


class ExampleError(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise ExampleError(message)


def equal(actual, expected, message):
    # Never interpolate private row, pin, token or acknowledgment values into errors.
    check(actual == expected, message)


def environment(config=None):
    # Discard any real deployment settings or failure-injection settings. All HTTP
    # requests and PostgreSQL connections in this demo use disposable loopback ports.
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("BPIM_", "PG"))
    }
    env.update({"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"})
    env.update(config or {})
    return env


def run(label, argv, config=None, data=None):
    result = subprocess.run(
        argv,
        cwd=ROOT,
        env=environment(config),
        input=data,
        text=True,
        capture_output=True,
        timeout=180,
        check=False,
    )
    if result.returncode:
        # Operator/CLI diagnostics can contain private input on some error paths.
        raise ExampleError(f"{label} failed (exit {result.returncode})")
    return result.stdout.strip()


def executable(name):
    # Keep every console script on the interpreter selected by uv run --locked.
    return str(Path(sys.executable).with_name(name))


def cli(label, *arguments, config=None, body=None):
    return json.loads(
        run(
            label,
            [executable("bpim"), *arguments],
            config,
            json.dumps(body) if body is not None else None,
        )
    )


def public_cli(base, token, *arguments, body=None):
    return cli(
        arguments[0], "--url", base, *arguments, config={"BPIM_TOKEN": token}, body=body
    )


@contextmanager
def timed(report, operation):
    start = perf_counter()
    yield
    report["elapsed_ms"][operation] = round((perf_counter() - start) * 1000, 3)


@dataclass
class Database:
    bootstrap: str

    def dsn(self, role="bpim_app"):
        # scripts/postgres provisions fixed synthetic role passwords. Never emit
        # these DSNs. The HTTP service receives only the non-owner runtime DSN.
        return make_conninfo(self.bootstrap, user=role, password=role)

    def migrate(self):
        run(
            "bpim-migrate",
            [executable("bpim-migrate")],
            {"BPIM_MIGRATION_DATABASE_URL": self.dsn("bpim_migration")},
        )

    def new_database(self):
        """Erase only this demo's isolated destination and install a fresh identity."""
        with psycopg.connect(
            self.bootstrap, dbname="postgres", autocommit=True
        ) as conn:
            conn.execute("DROP DATABASE bpim WITH (FORCE)")
            conn.execute("CREATE DATABASE bpim OWNER bpim_migration")
            conn.execute("REVOKE TEMPORARY ON DATABASE bpim FROM PUBLIC")
        with psycopg.connect(self.bootstrap) as conn:
            conn.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        self.migrate()


@contextmanager
def database(label):
    name = f"bpim-archive-example-{label}-{uuid4().hex}"
    config = {"BPIM_POSTGRES_CONTAINER": name}
    command = str(ROOT / "scripts/postgres")
    try:
        # --bootstrap provisions roles but leaves schema installation to the
        # explicit migration below, with the already locked Python environment.
        db = Database(
            run(f"provision {label}", [command, "start", "--bootstrap"], config)
        )
        db.migrate()
        yield db
    finally:
        result = subprocess.run(
            [command, "stop"],
            env=environment(config),
            capture_output=True,
            timeout=60,
            check=False,
        )
        if result.returncode:
            exists = subprocess.run(
                ["podman", "container", "exists", name],
                capture_output=True,
                timeout=15,
                check=False,
            )
            check(exists.returncode == 1, f"cleanup failed for the {label} container")


def origin():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{listener.getsockname()[1]}"


def credentials():
    return {name: token_hex(32) for name in (OWNER, WORKER, *HUMANS, OUTSIDER)}


@contextmanager
def service(db, base, storage, key, tokens):
    config = {
        "BPIM_BASE_URL": base,
        "BPIM_HOST": "127.0.0.1",
        "BPIM_PORT": str(urlsplit(base).port),
        "BPIM_DATABASE_URL": db.dsn(),
        "BPIM_ARCHIVE_ROOT": str(storage),
        "BPIM_ARCHIVE_KEY_FILE": str(key),
        "BPIM_CREDENTIALS": json.dumps(tokens),
        "BPIM_HUMANS": json.dumps(HUMANS),
    }
    process = subprocess.Popen(
        [executable("bpim-service")],
        cwd=ROOT,
        env=environment(config),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = perf_counter() + 30
        with httpx.Client(trust_env=False, timeout=0.5) as health:
            while perf_counter() < deadline:
                check(process.poll() is None, "bpim-service exited during startup")
                try:
                    if health.get(base + "/health").json() == {"ready": True}:
                        break
                except httpx.RequestError, ValueError:
                    pass
                sleep(0.1)
            else:
                raise ExampleError("bpim-service readiness timed out")
        yield
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def scope(case):
    return (
        case.get("scope_id")
        or urlsplit(case["address"]).path.rstrip("/").rsplit("/", 1)[-1]
    )


def scoped_rows(db, case):
    """Independently audit all case-owned tables in both SQL schemas.

    Keep exact row data in memory for equality checks, publish counts only.
    """
    with psycopg.connect(db.dsn()) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        conn.execute("SET LOCAL TIME ZONE 'UTC'")
        rows = {
            table: []
            for table in PURGED
            | RETAINED
            | {"bpim_registry.restored_from", "bpim_registry.activation_request"}
        }
        records = conn.execute(
            """
            SELECT 'bpim_scopes.scope', to_jsonb(t)::text FROM bpim_scopes.scope t WHERE id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.scope_counter', to_jsonb(t)::text FROM bpim_scopes.scope_counter t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.resource', to_jsonb(t)::text FROM bpim_scopes.resource t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.resource_revision', to_jsonb(t)::text FROM bpim_scopes.resource_revision t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.direct_revision', to_jsonb(t)::text FROM bpim_scopes.direct_revision t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.journal', to_jsonb(t)::text FROM bpim_scopes.journal t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.lease', to_jsonb(t)::text FROM bpim_scopes.lease t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.historical_lease', to_jsonb(t)::text FROM bpim_scopes.historical_lease t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.completion', to_jsonb(t)::text FROM bpim_scopes.completion t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_scopes.blob', to_jsonb(t)::text FROM bpim_scopes.blob t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'bpim_registry.casefile', to_jsonb(t)::text FROM bpim_registry.casefile t WHERE id = %(case)s
            UNION ALL SELECT 'bpim_registry.worker', to_jsonb(t)::text FROM bpim_registry.worker t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.create_request', to_jsonb(t)::text FROM bpim_registry.create_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.workflow_request', to_jsonb(t)::text FROM bpim_registry.workflow_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.lifecycle_request', to_jsonb(t)::text FROM bpim_registry.lifecycle_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.archive_catalog', to_jsonb(t)::text FROM bpim_registry.archive_catalog t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.restore_verification', to_jsonb(t)::text FROM bpim_registry.restore_verification t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.retirement_intent', to_jsonb(t)::text FROM bpim_registry.retirement_intent t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.restored_from', to_jsonb(t)::text FROM bpim_registry.restored_from t WHERE case_id = %(case)s
            UNION ALL SELECT 'bpim_registry.activation_request', to_jsonb(t)::text FROM bpim_registry.activation_request t WHERE case_id = %(case)s
        """,
            {"scope": scope(case), "case": case["id"]},
        )
        for table, row in records:
            rows[table].append(row)
        return {table: sorted(values) for table, values in rows.items()}


def counts(rows):
    return {table: len(values) for table, values in sorted(rows.items())}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def register(owner, case, request_id, data):
    return owner.workflow(
        case,
        "register-blob",
        request_id,
        digest=digest(data),
        length=len(data),
        base64=base64.b64encode(data).decode(),
    )


def submission(refs, **evidence):
    return {
        "verdict": "passed",
        "commit": digest(b"archive-example-fixture"),
        "evidence": evidence,
        "refs": refs,
        "amendment": None,
    }


def candidate(worker, case, pin):
    for item in worker.candidates():
        if item["case"]["id"] == case["id"]:
            check(pin in item["ready"], "expected occurrence is not ready")
            return item["case"]
    raise ExampleError("expected candidate case is missing")


def populate(owner, worker, reviewer, tokens, report):
    a = owner.create("archive-A", TITLE)
    b = owner.create("archive-B", TITLE)
    check(
        a["id"] != b["id"] and scope(a) != scope(b),
        "cases must have distinct identities",
    )
    for case in (a, b):
        owner.grant_worker(case, "worker", WORKER)

    source = (ROOT / "tests/fixtures/definitions/checks.toml").read_text()
    definition = owner.publish_definition(
        a, "publish-v1", "checks", "first-edition", "beads-toml", source
    )
    plan = owner.put_revision(a, "plan", "plan", "plan", {"formula_pins": [definition]})
    policy = owner.configure_policy(
        a,
        "review-policy",
        {"review": {"required": True, "approvers": [REVIEWER]}},
        "review",
        legacy_base=None,
    )
    base = policy["active"]
    proposal = owner.propose_plan(a, "propose", base, plan)["proposal"]
    decision = reviewer.decide_plan(a, "decide", proposal, base, "approve")
    equal(
        owner.show(a, decision["active"])["body"]["plan"],
        plan,
        "gate did not authorize plan",
    )
    first = owner.invoke_definition(
        a, "invoke-one", definition, plan, "process", {"repo": "one"}
    )
    second = owner.invoke_definition(
        a, "invoke-two", definition, plan, "process", {"repo": "two"}
    )
    equal(first["template"], second["template"], "invocations must share one template")
    check(first["run"] != second["run"], "invocations must have distinct runs")

    attachment = register(owner, a, "register", BINARY_EVIDENCE)
    lint = first["steps"]["lint"]["occurrence"]
    observed = candidate(worker, a, lint)
    with timed(report, "claim_http"):
        grant = worker.claim(observed, "lint-claim", lint, 3600)
    submitted = submission(
        [first["steps"]["lint"]["input"]],
        inspection={"data": {"passed": True}, "blobs": [attachment]},
        [REDACTED:assigned-secret]
    )
    completed = worker.complete(a, "lint-complete", lint["id"], grant, submitted)
    equal(
        worker.complete(a, "lint-complete-second-key", lint["id"], grant, submitted),
        completed,
        "accepted completion must keep its original result",
    )
    newer = owner.publish_definition(
        a,
        "publish-v2",
        "checks",
        "second-edition",
        "beads-toml",
        source.replace("Lint {{repo}}", "Lint revised {{repo}}"),
    )
    check(
        newer["id"] == definition["id"] and newer["rev"] != definition["rev"],
        "expected newer definition",
    )

    confidential_id = "confidential-input-" + uuid4().hex
    private_bytes = b"withheld:" + grant["token"].encode()
    withheld = register(owner, a, "register-private", private_bytes)
    old_body = {
        "attachment": withheld,
        "private-marker": confidential_id,
        "inspection": {"data": {"number": 1}, "blobs": []},
    }
    new_body = {
        "private-marker": confidential_id,
        "secret": tokens[WORKER],
        "inspection": {"data": {"number": 2}, "blobs": []},
    }
    historical = owner.put_revision(a, "input-old", confidential_id, "input", old_body)
    held = owner.create_occurrence(a, "held", "held", plan, [historical], [])
    held_grant = worker.claim(a, "held-claim", held, 3600)
    current = owner.put_revision(a, "input-new", confidential_id, "input", new_body)
    disposable = owner.put_revision(
        a, "disposable", "disposable", "input", {"value": 3}
    )
    tombstone = owner.workflow(
        a,
        "tombstone",
        "tombstone",
        id=disposable["id"],
        expected_head=disposable["rev"],
    )

    other_plan = owner.put_revision(b, "plan", "plan", "plan", {"steps": ["held"]})
    shared = register(owner, b, "register", BINARY_EVIDENCE)
    other_input = owner.put_revision(
        b, "input-old", confidential_id, "input", {"attachment": shared}
    )
    return {
        "a": a,
        "b": b,
        "other_plan": other_plan,
        "other_input": other_input,
        "definition": definition,
        "newer": newer,
        "plan": plan,
        "base": base,
        "proposal": proposal,
        "decision": decision,
        "runs": [(first, "one"), (second, "two")],
        "lint": lint,
        "grant": grant,
        "submitted": submitted,
        "completed": completed,
        "held": held,
        "held_grant": held_grant,
        "historical": historical,
        "current": current,
        "old_body": old_body,
        "new_body": new_body,
        "disposable": disposable,
        "tombstone": tombstone,
        "confidential_id": confidential_id,
        "private_bytes": private_bytes,
    }


def progress_b(owner, worker, fixture, stage, report):
    case = fixture["b"]
    # The first B occurrence uses the same local id as A's held occurrence.
    local_id = "held" if not report["b_completed"] else "work-" + stage
    pin = owner.create_occurrence(
        case,
        "create-" + local_id,
        local_id,
        fixture["other_plan"],
        [fixture["other_input"]],
        [],
    )
    observed = candidate(worker, case, pin)
    grant = worker.claim(observed, "claim-" + local_id, pin, 3600)
    result = worker.complete(
        case,
        "complete-" + local_id,
        pin["id"],
        grant,
        submission([fixture["other_input"]]),
    )
    equal(
        worker.show(case, result["outcome"])["body"]["verdict"],
        "passed",
        "B completion failed",
    )
    report["b_completed"].append(stage)


def process_checks(owner, case, fixture):
    runs = fixture["runs"]
    template_pin = runs[0][0]["template"]
    template = owner.show(case, template_pin)["body"]
    equal(template["definition"], fixture["definition"], "template changed definition")
    equal(
        template["graph"]["steps"][0]["title"], "Lint {{repo}}", "template became bound"
    )
    equal(
        owner.show(case, {"id": fixture["definition"]["id"]})["id"],
        fixture["newer"],
        "definition head changed",
    )
    for ack, repo in runs:
        invocation = owner.show(case, ack["invocation"])["body"]
        equal(
            invocation["definition"],
            fixture["definition"],
            "invocation edition changed",
        )
        equal(invocation["run"], ack["run"], "invocation lost run pin")
        equal(
            invocation["template"], template_pin, "invocation lost shared template pin"
        )
        for binding in ("supplied", "resolved"):
            equal(invocation["bindings"][binding], {"repo": repo}, "bindings changed")
        equal(
            owner.show(case, ack["run"])["body"]["steps"],
            ack["steps"],
            "historical run changed",
        )
        head = owner.show(case, {"id": ack["run"]["id"]})
        expected = {
            name: "completed" if repo == "one" and name == "lint" else "open"
            for name in ack["steps"]
        }
        equal(
            {name: step["state"] for name, step in head["body"]["steps"].items()},
            expected,
            "run progress changed",
        )
        check(
            (head["id"] == ack["run"]) == (repo == "two"),
            "run revision history changed",
        )
        for name, step in ack["steps"].items():
            bound = owner.show(case, step["input"])["body"]
            occurrence = owner.show(case, step["occurrence"])["body"]
            equal(
                bound["step"]["title"], f"{name.title()} {repo}", "bound title changed"
            )
            equal(occurrence["inputs"], [step["input"]], "occurrence lost input pin")
            equal(occurrence["dispatch"], bound["dispatch"], "dispatch linkage changed")

    acknowledged, grant = fixture["completed"], fixture["grant"]
    outcome = owner.show(case, acknowledged["outcome"])["body"]
    evidence = owner.show(case, acknowledged["evidence"])["body"]
    attempt = owner.show(case, grant["attempt"])["body"]
    check(
        outcome["verdict"] == evidence["verdict"] == "passed",
        "completion verdict changed",
    )
    equal(outcome["evidence"], acknowledged["evidence"], "outcome lost evidence pin")
    equal(outcome["attempt"], grant["attempt"], "outcome lost attempt pin")
    equal(evidence["attempt"], grant["attempt"], "evidence lost attempt pin")
    equal(
        attempt["inputs"],
        [runs[0][0]["steps"]["lint"]["input"]],
        "attempt lost input pin",
    )
    equal(attempt["dispatch"], outcome["dispatch"], "outcome lost dispatch link")
    decision = fixture["decision"]
    equal(
        owner.show(case, decision["proposal"])["body"]["decision"],
        decision["decision"],
        "proposal lost decision pin",
    )
    decided = owner.show(case, decision["decision"])["body"]
    equal(decided["proposal"], fixture["proposal"], "decision lost proposal pin")
    equal(decided["base"], fixture["base"], "decision lost base pin")
    equal(decided["decision"], "approve", "decision changed")
    active = owner.show(case, {"id": "workflow/active-plan"})
    equal(active["id"], decision["active"], "active decision revision changed")
    equal(
        owner.show(case, active["body"]["plan"])["body"]["formula_pins"],
        [fixture["definition"]],
        "authorized plan lost definition pin",
    )
    equal(
        owner.show(case, fixture["historical"])["body"],
        fixture["old_body"],
        "old input revision changed",
    )
    equal(
        owner.show(case, fixture["current"])["body"],
        fixture["new_body"],
        "new input revision changed",
    )
    equal(
        owner.show(case, {"id": fixture["historical"]["id"]})["id"],
        fixture["current"],
        "confidential input head changed",
    )
    equal(
        owner.show(case, fixture["held_grant"]["attempt"])["body"]["inputs"],
        [fixture["historical"]],
        "held attempt lost historical input",
    )
    equal(
        owner.show(case, fixture["tombstone"])["body"]["previous"],
        fixture["disposable"],
        "tombstone lost predecessor",
    )
    equal(
        owner.show(case, {"id": fixture["disposable"]["id"]})["id"],
        fixture["tombstone"],
        "tombstone head changed",
    )
    equal(
        owner.show(case, fixture["disposable"])["body"],
        {"value": 3},
        "deleted input history changed",
    )


def identity_arguments(sealed):
    return [
        "--scope-id",
        sealed["scope_id"],
        "--generation",
        str(sealed["generation"]),
        "--cut",
        str(sealed["cut"]),
    ]


def digest_arguments(catalog):
    return [
        "--inspection-digest",
        catalog["inspection"]["digest"],
        "--private-digest",
        catalog["resumable"]["digest"],
    ]


def refused(action, *args, statuses):
    try:
        action(*args)
    except httpx.HTTPStatusError as exc:
        check(exc.response.status_code in statuses, "unexpected refusal status")
    else:
        raise ExampleError("operation unexpectedly authorized")


def replay_checks(db, base, tokens, fixture, sealed, source_rows, storage):
    with (
        Client(base, tokens[OWNER]) as owner,
        Client(base, tokens[WORKER]) as worker,
        Client(base, tokens[REVIEWER]) as reviewer,
    ):
        case = owner.open(sealed["id"])
        check(
            case["state"] == "replay-only"
            and case["generation"] == sealed["generation"],
            "restore must be replay-only at source generation",
        )
        check(
            case["address"] != sealed["address"] and scope(case) == scope(sealed),
            "restore routing identity mismatch",
        )
        equal(
            owner.create("archive-A", TITLE),
            case,
            "factory retry changed restored identity",
        )
        equal(worker.candidates(), [], "replay-only case is dispatchable")
        equal(worker.ready(case)["ready"], [], "replay-only case is ready")
        before = scoped_rows(db, case)
        process_checks(owner, case, fixture)
        for key, pin, grant in [
            ("lint-claim", fixture["lint"], fixture["grant"]),
            ("held-claim", fixture["held"], fixture["held_grant"]),
        ]:
            replay_pin = {**pin, "scope": sealed["address"]}
            equal(
                worker.claim(case, key, replay_pin, 3600),
                grant,
                "original claim acknowledgment changed",
            )
        for key in ("lint-complete", "lint-complete-second-key"):
            equal(
                worker.complete(
                    case,
                    key,
                    fixture["lint"]["id"],
                    fixture["grant"],
                    fixture["submitted"],
                ),
                fixture["completed"],
                "original completion acknowledgment changed",
            )
        equal(
            reviewer.decide_plan(
                case, "decide", fixture["proposal"], fixture["base"], "approve"
            ),
            fixture["decision"],
            "original gate acknowledgment changed",
        )
        with Client(base, tokens[OTHER_HUMAN]) as other_human:
            refused(
                other_human.decide_plan,
                case,
                "decide",
                fixture["proposal"],
                fixture["base"],
                "approve",
                statuses={403, 404},
            )
        refused(
            worker.claim, case, "fresh-claim", fixture["lint"], 3600, statuses={409}
        )
        equal(scoped_rows(db, case), before, "replay changed the restored inventory")
        for table in (
            PURGED
            | {
                "bpim_scopes.scope",
                "bpim_registry.create_request",
                "bpim_registry.lifecycle_request",
            }
        ) - {"bpim_scopes.lease", "bpim_scopes.historical_lease"}:
            equal(
                before[table],
                source_rows[table],
                f"restored source rows changed in {table}",
            )
        equal(before["bpim_scopes.lease"], [], "restore activated live leases")
        equal(
            before["bpim_scopes.historical_lease"],
            source_rows["bpim_scopes.lease"],
            "historical lease facts changed",
        )
        for data in (BINARY_EVIDENCE, fixture["private_bytes"]):
            equal(
                (
                    storage / "objects" / digest(scope(case).encode()) / digest(data)
                ).read_bytes(),
                data,
                "restored evidence bytes changed",
            )
        return counts(before)


def archive_files(bundle):
    return {
        str(path.relative_to(bundle)): digest(path.read_bytes())
        for path in bundle.rglob("*")
        if path.is_file()
    }


def inspect_offline(bundle, catalog, fixture, tokens, source_rows, root, report):
    copied = shutil.copytree(bundle / "inspection", root / "offline-inspection")
    with timed(report, "inspect_cli"):
        manifest = cli(
            "offline inspect",
            "inspect",
            str(copied),
            "--expected-digest",
            catalog["inspection"]["digest"],
        )
    equal(
        len(manifest["heads"]),
        len(source_rows["bpim_scopes.resource"]),
        "inspection lost heads",
    )
    equal(
        len(manifest["revisions"]),
        len(source_rows["bpim_scopes.resource_revision"]),
        "inspection lost history",
    )
    equal(
        len(manifest["frames"]),
        len(source_rows["bpim_scopes.journal"]),
        "inspection lost frames",
    )
    equal(manifest["frames"][-1]["kind"], "sealed", "inspection omitted final seal")
    equal(
        (copied / f"blob-{digest(BINARY_EVIDENCE)}.bin").read_bytes(),
        BINARY_EVIDENCE,
        "public evidence changed",
    )
    check(
        {row["digest"]: row["member"] for row in manifest["blobs"]}[
            digest(fixture["private_bytes"])
        ]
        is None,
        "withheld blob became a public member",
    )
    forbidden = [
        *tokens.values(),
        fixture["grant"]["token"],
        fixture["held_grant"]["token"],
        fixture["confidential_id"],
    ]
    public_data = [json.dumps(manifest).encode()]
    for path in copied.iterdir():
        public_data.extend([path.name.encode(), path.read_bytes()])
    check(
        all(
            secret.encode() not in data for secret in forbidden for data in public_data
        ),
        "private marker appeared in inspection",
    )
    sizes = {
        "manifest_edn": (copied / "manifest.edn").stat().st_size,
        "inspection_total": sum(path.stat().st_size for path in copied.iterdir()),
        "resumable_ciphertext": (bundle / "private/resume.fernet").stat().st_size,
    }
    sizes["paired_total"] = sizes["inspection_total"] + sizes["resumable_ciphertext"]
    equal(
        sizes["inspection_total"],
        catalog["inspection"]["size"],
        "inspection size differs from catalog",
    )
    equal(
        sizes["resumable_ciphertext"],
        catalog["resumable"]["size"],
        "private size differs from catalog",
    )
    report["archive_bytes"] = sizes
    report["inspection"] = {
        "heads": len(manifest["heads"]),
        "revisions": len(manifest["revisions"]),
        "frames": len(manifest["frames"]),
        "registered_blobs": len(manifest["blobs"]),
        "public_blobs": sum(row["member"] is not None for row in manifest["blobs"]),
        "secret_scan_passed": True,
    }


def restore_copy(
    db, base, storage, key, bundle, sealed, catalog, report, timing, started=None
):
    config = {
        "BPIM_IMPORT_DATABASE_URL": db.dsn("bpim_import"),
        "BPIM_ARCHIVE_ROOT": str(storage),
        "BPIM_ARCHIVE_KEY_FILE": str(key),
        "BPIM_RESTORE_PRINCIPALS": json.dumps(PRINCIPALS),
    }
    destination_id = cli("destination-id", "destination-id", config=config)[
        "destination_id"
    ]
    args = [
        "--destination-id",
        destination_id,
        "--case-id",
        sealed["id"],
        *identity_arguments(sealed),
        *digest_arguments(catalog),
    ]
    started_at = perf_counter()
    with timed(report, timing):
        if started is not None:
            started.set()
        cli(
            "restore",
            "restore",
            "--bundle",
            str(bundle),
            "--destination-origin",
            base,
            *args,
            config=config,
        )
    return destination_id, args, (started_at, perf_counter())


def retirement_checks(
    source, owner, worker, base, tokens, fixture, sealed, catalog, bundle, root, report
):
    a_before = scoped_rows(source, sealed)
    b_before = scoped_rows(source, fixture["b"])
    report["source_rows_before_retire"] = {"A": counts(a_before), "B": counts(b_before)}
    saved_files = archive_files(bundle)
    for principal in (WORKER, REVIEWER, OTHER_HUMAN, OUTSIDER):
        with Client(base, tokens[principal]) as other:
            refused(other.retire_case, sealed, catalog, "retire-A", statuses={403, 404})
    wrong_case = {**sealed, "id": fixture["b"]["id"], "scope_id": scope(fixture["b"])}
    refused(owner.retire_case, wrong_case, catalog, "retire-A", statuses={404, 409})
    equal(scoped_rows(source, sealed), a_before, "refused retirement changed A")
    equal(
        scoped_rows(source, fixture["b"]), b_before, "foreign archive handle changed B"
    )
    with timed(report, "retire_http"):
        receipt = owner.retire_case(sealed, catalog, "retire-A")
    equal(receipt["state"], "retired", "retirement did not commit")
    equal(
        receipt["source_objects"],
        "reclaimed-after-commit",
        "unexpected source object cleanup contract",
    )
    with timed(report, "retire_retry_cli"):
        retry = public_cli(
            base,
            tokens[OWNER],
            "archive",
            sealed["id"],
            "retire",
            "--request-id",
            "retire-A",
            *identity_arguments(sealed),
            "--handle",
            catalog["handle"],
            "--locator",
            catalog["locator"],
            *digest_arguments(catalog),
        )
    equal(retry, receipt, "retirement retry changed acknowledgment")
    status = owner.archive_status(sealed)
    check(
        status["status"] == "retired" and status["cleanup_completed"],
        "retirement cleanup has not completed",
    )
    for field in (
        "locator",
        "inspection",
        "resumable",
        "integrity_verified",
        "restore_verified",
    ):
        equal(status[field], catalog[field], "retirement changed archive catalog")
    terminal = owner.open(sealed["id"])
    check(
        terminal["state"] == "retired"
        and terminal["id"] == sealed["id"]
        and terminal["address"] == sealed["address"],
        "terminal directory identity changed",
    )
    equal(
        owner.create("archive-A", TITLE),
        terminal,
        "factory retry replaced terminal identity",
    )
    refused(owner.show, fixture["a"], fixture["definition"], statuses={404, 410})
    refused(
        worker.claim,
        fixture["a"],
        "lint-claim",
        fixture["lint"],
        3600,
        statuses={404, 409, 410},
    )
    check(
        all(item["case"]["id"] != sealed["id"] for item in worker.candidates()),
        "retired scope reappeared in candidates",
    )

    a_after = scoped_rows(source, sealed)
    b_after = scoped_rows(source, fixture["b"])
    check(
        PURGED.issubset(a_after) and all(not a_after[table] for table in PURGED),
        "live scoped rows survived retirement",
    )
    check(
        all(a_after[table] for table in RETAINED),
        "required retirement record disappeared",
    )
    for table in RETAINED - {
        "bpim_registry.casefile",
        "bpim_registry.retirement_intent",
    }:
        equal(
            a_after[table],
            a_before[table],
            f"retirement changed durable record in {table}",
        )
    equal(
        len(a_after["bpim_registry.retirement_intent"]),
        1,
        "expected a single retirement intent and result",
    )
    equal(b_after, b_before, "retirement changed B rows")
    check(
        not (root / "objects" / digest(scope(sealed).encode())).exists(),
        "source A objects were not reclaimed",
    )
    equal(
        (
            root
            / "objects"
            / digest(scope(fixture["b"]).encode())
            / digest(BINARY_EVIDENCE)
        ).read_bytes(),
        BINARY_EVIDENCE,
        "shared digest in B was removed",
    )
    equal(
        archive_files(bundle), saved_files, "retirement changed immutable archive files"
    )
    report["source_rows_after_retire"] = {"A": counts(a_after), "B": counts(b_after)}
    report["retirement"] = {
        "roles_refused": 4,
        "foreign_archive_handle_refused": True,
        "source_objects_reclaimed": True,
        "cleanup_completed": True,
        "exact_retry": True,
        "stable_terminal_identity": True,
        "B_inventory_unchanged": True,
        "archive_bytes_unchanged": True,
    }


def exercise(source, destination, root, report):
    source_root, destination_root = root / "source", root / "destination"
    source_root.mkdir(mode=0o700)
    destination_root.mkdir(mode=0o700)
    key_dir = root / "key"
    key_dir.mkdir(mode=0o700)
    key = key_dir / "archive.key"
    key.write_bytes(Fernet.generate_key())
    key.chmod(0o600)
    source_base, source_tokens = origin(), credentials()
    with (
        service(source, source_base, source_root, key, source_tokens),
        Client(source_base, source_tokens[OWNER]) as owner,
        Client(source_base, source_tokens[WORKER]) as worker,
        Client(source_base, source_tokens[REVIEWER]) as reviewer,
    ):
        print("Building two source cases", file=sys.stderr)
        fixture = populate(owner, worker, reviewer, source_tokens, report)
        a = fixture["a"]
        process_checks(owner, a, fixture)
        stale_pin = fixture["runs"][1][0]["steps"]["lint"]["occurrence"]
        stale_candidate = candidate(worker, a, stale_pin)
        lifecycle = ["workflow", a["id"]]
        with timed(report, "close_cli"):
            closed = public_cli(
                source_base,
                source_tokens[OWNER],
                *lifecycle,
                "close",
                "--generation",
                str(a["generation"]),
                "--request-id",
                "close-A",
                body={"scope_id": scope(a), "decision": "Archive this generation"},
            )
        equal(closed["state"], "closed", "case did not close")
        closed_rows = scoped_rows(source, a)
        refused(
            worker.claim, stale_candidate, "late-claim", stale_pin, 3600, statuses={409}
        )
        equal(scoped_rows(source, a), closed_rows, "stale candidate mutated A")
        report["stale_candidate_refused"] = True
        progress_b(owner, worker, fixture, "after-close", report)
        with timed(report, "seal_cli"):
            sealed = public_cli(
                source_base,
                source_tokens[OWNER],
                *lifecycle,
                "seal",
                "--generation",
                str(a["generation"]),
                "--request-id",
                "seal-A",
                body={"scope_id": scope(a)},
            )
        equal(sealed["state"], "sealed", "case did not seal")
        source_rows = scoped_rows(source, sealed)
        report["sealed_cut"] = sealed["cut"]
        report["sealed_bounds_bytes"] = sealed["bounds"]
        report["source_A_at_cut"] = counts(source_rows)
        report["dataset"] = {
            "source_cases": 2,
            "A_process_runs": 2,
            "A_steps_per_run": 3,
            "A_registered_blob_bytes": len(BINARY_EVIDENCE)
            + len(fixture["private_bytes"]),
            "A_public_blob_bytes": len(BINARY_EVIDENCE),
            "B_registered_blob_bytes": len(BINARY_EVIDENCE),
        }
        progress_b(owner, worker, fixture, "after-seal", report)
        archive = ["archive", sealed["id"]]
        print("Exporting and inspecting the sealed cut", file=sys.stderr)
        with timed(report, "export_cli"):
            catalog = public_cli(
                source_base,
                source_tokens[OWNER],
                *archive,
                "export",
                *identity_arguments(sealed),
            )
        bundle = source_root / "bundles" / catalog["locator"]
        inspect_offline(
            bundle, catalog, fixture, source_tokens, source_rows, root, report
        )
        progress_b(owner, worker, fixture, "after-export", report)
        with timed(report, "integrity_verify_http"):
            integrity = owner.verify_archive(sealed, catalog)
        check(
            integrity["integrity_verified"] and not integrity["restore_verified"],
            "unexpected initial verification state",
        )
        refused(owner.retire_case, sealed, integrity, "retire-A", statuses={409})
        transport = shutil.copytree(bundle, root / "transported-bundle")
        destination_base, destination_tokens = origin(), credentials()
        print(
            "Restoring into an isolated provider and verifying equality",
            file=sys.stderr,
        )
        # The import process has only destination DSN, transported package and key.
        # Exercise B through a separate source service while its restore CLI runs.
        started = Event()
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(
                restore_copy,
                destination,
                destination_base,
                destination_root,
                key,
                transport,
                sealed,
                catalog,
                report,
                "restore_cli",
                started,
            )
            if not started.wait(30):
                pending.result()
                raise ExampleError("restore CLI did not start")
            b_started = perf_counter()
            progress_b(owner, worker, fixture, "during-restore", report)
            b_finished = perf_counter()
            first_id, args, (restore_started, restore_finished) = pending.result()
        report["restore_overlap"] = {
            "B_action_ms": round((b_finished - b_started) * 1000, 3),
            "B_completed_within_restore_cli": restore_started <= b_started
            and b_finished <= restore_finished,
        }
        with service(
            destination, destination_base, destination_root, key, destination_tokens
        ):
            report["destination_rows_after_restore"] = replay_checks(
                destination,
                destination_base,
                destination_tokens,
                fixture,
                sealed,
                source_rows,
                destination_root,
            )
        # Restart the actual destination service and recover the original receipts again.
        with service(
            destination, destination_base, destination_root, key, destination_tokens
        ):
            equal(
                replay_checks(
                    destination,
                    destination_base,
                    destination_tokens,
                    fixture,
                    sealed,
                    source_rows,
                    destination_root,
                ),
                report["destination_rows_after_restore"],
                "restart changed restored inventory",
            )
        with timed(report, "verify_restore_cli"):
            cli(
                "verify-restore",
                "verify-restore",
                *args,
                config={
                    "BPIM_VERIFIER_DATABASE_URL": source.dsn("bpim_verifier"),
                    "BPIM_DESTINATION_VERIFIER_DATABASE_URL": destination.dsn(
                        "bpim_verifier"
                    ),
                    "BPIM_ARCHIVE_ROOT": str(source_root),
                    "BPIM_DESTINATION_ARCHIVE_ROOT": str(destination_root),
                    "BPIM_ARCHIVE_KEY_FILE": str(key),
                },
            )
        verified = owner.archive_status(sealed)
        check(
            verified["integrity_verified"]
            and verified["restore_verified"]
            and verified["status"] == "verified",
            "independent restore verification failed",
        )
        report["restore_verified"] = True
        progress_b(owner, worker, fixture, "after-verify", report)
        print("Retiring A and retrieving the archive again", file=sys.stderr)
        retirement_checks(
            source,
            owner,
            worker,
            source_base,
            source_tokens,
            fixture,
            sealed,
            verified,
            bundle,
            source_root,
            report,
        )
        progress_b(owner, worker, fixture, "after-retire", report)

        # Two containers for the demonstration. Reinitialize only the isolated
        # destination database and use a fresh evidence root for the second import.
        destination.new_database()
        restored_root = root / "destination-after-retire"
        restored_root.mkdir(mode=0o700)
        retrieved = shutil.copytree(bundle, root / "retrieved-after-retire")
        equal(
            archive_files(retrieved),
            archive_files(transport),
            "retrieved package differs from first transport",
        )
        second_base, second_tokens = origin(), credentials()
        second_id, _, _ = restore_copy(
            destination,
            second_base,
            restored_root,
            key,
            retrieved,
            sealed,
            catalog,
            report,
            "restore_after_retire_cli",
        )
        check(
            second_id != first_id,
            "second restore must have a new installation identity",
        )
        with service(destination, second_base, restored_root, key, second_tokens):
            report["destination_rows_after_retirement"] = replay_checks(
                destination,
                second_base,
                second_tokens,
                fixture,
                sealed,
                source_rows,
                restored_root,
            )
        equal(
            report["destination_rows_after_retirement"],
            report["destination_rows_after_restore"],
            "second restore changed row counts",
        )
        progress_b(owner, worker, fixture, "after-second-restore", report)
        report["source_B_final_rows"] = counts(scoped_rows(source, fixture["b"]))
        report["post_retirement_replay_verified"] = True


def describe_environment(db):
    with psycopg.connect(db.dsn()) as conn:
        row = conn.execute(
            "SELECT current_setting('server_version'), current_user, max(version) FROM bpim_registry.migration"
        ).fetchone()
        check(row is not None, "provider environment unavailable")
        version, role, migration = row or (None, None, None)
    return {
        "platform": f"{platform.system()} {platform.release()} {platform.machine()}",
        "logical_cpus": os.cpu_count(),
        "python": platform.python_version(),
        "uv": run("uv version", ["uv", "--version"]),
        "podman": run("Podman version", ["podman", "--version"]),
        "postgresql": version,
        "image": "docker.io/library/postgres:16-alpine",
        "image_digest": run(
            "image digest",
            [
                "podman",
                "image",
                "inspect",
                "docker.io/library/postgres:16-alpine",
                "--format",
                "{{.Digest}}",
            ],
        ),
        "runtime_role": role,
        "migration_version": migration,
    }


def main():
    os.umask(0o077)
    os.environ.update(
        {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
    )
    report = {"completed": False, "elapsed_ms": {}, "b_completed": []}
    try:
        with (
            TemporaryDirectory(prefix="bpim-archive-example-") as temporary,
            database("source") as source,
            database("destination") as destination,
        ):
            report["environment"] = describe_environment(source)
            exercise(source, destination, Path(temporary), report)
        report["completed"] = True
    except KeyboardInterrupt:
        print("Archive example interrupted", file=sys.stderr)
    except ExampleError as exc:
        print(str(exc), file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 -- redact all errors at the CLI boundary
        # Exception arguments, SQL diagnostics, URLs and response bodies can carry
        # private values. Report only the class and code location for this demo.
        location = traceback.extract_tb(exc.__traceback__)[-1]
        status = (
            f" (HTTP {exc.response.status_code})"
            if isinstance(exc, httpx.HTTPStatusError)
            else ""
        )
        print(
            f"Archive example failed: {type(exc).__name__}{status} at {Path(location.filename).name}:{location.lineno}",
            file=sys.stderr,
        )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["completed"] else 1


if __name__ == "__main__":
    sys.exit(main())
