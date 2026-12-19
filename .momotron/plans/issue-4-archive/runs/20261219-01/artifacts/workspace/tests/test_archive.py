"""Portable inspection, private resume inventory and immutable archive publication."""

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from archive_fixture import BINARY_EVIDENCE, populate_archive
from cryptography.fernet import Fernet
from test_fence import cut_state
from test_integration import (  # noqa: F401
    TOKENS,
    database,
    install_predecessor,
    predecessor_database,
    role_dsn,
    service,
)
from test_workflow import connect, origin, refused, scope_id

from bpim.archive import archive_locator
from bpim.archive_inventory import canonical_json, identity_for, read_inventory
from bpim.archive_storage import ArchiveStorage, sha256
from bpim.client import Client
from bpim.inspection import verify_inspection
from bpim.private_archive import read_private_package


def key_config(tmp_path, monkeypatch):
    folder = tmp_path / "keys"
    folder.mkdir(mode=0o700)
    key = folder / "archive.key"
    key.write_bytes(Fernet.generate_key())
    key.chmod(0o600)
    monkeypatch.setenv("BPIM_ARCHIVE_KEY_FILE", str(key))
    return key


def source_inventory(dsn, case):
    with connect(dsn) as conn:
        row = conn.execute(
            "SELECT * FROM bpim_registry.casefile WHERE id = %s", (case["id"],)
        ).fetchone()
        assert row is not None
        return identity_for(row), read_inventory(conn, row)


def private_equal(actual, expected):
    if sha256(canonical_json(actual)) != sha256(canonical_json(expected)):
        pytest.fail("Private values differ")


def require_absent(data, markers):
    if any(marker.encode() in data for marker in markers):
        pytest.fail("Private marker appeared in inspection projection")


def operator_repair(dsn, root, case, registration, backup, cut=None):
    command = [
        str(Path(sys.executable).with_name("bpim")),
        "repair-blob",
        case["id"],
        "--scope-id",
        scope_id(case),
        "--generation",
        str(case["generation"]),
        "--digest",
        registration["digest"],
        "--length",
        str(registration["length"]),
        "--backup",
        str(backup),
    ]
    if cut is not None:
        command += ["--cut", str(cut)]
    env = {
        **os.environ,
        "BPIM_STORAGE_DATABASE_URL": role_dsn(dsn, "bpim_storage"),
        "BPIM_ARCHIVE_ROOT": str(root),
    }
    return subprocess.run(command, env=env, capture_output=True, text=True, check=False)


def test_repaired_two_run_archive(database, tmp_path, monkeypatch):  # noqa: F811
    key = key_config(tmp_path, monkeypatch)
    root = Path(os.environ["BPIM_ARCHIVE_ROOT"])
    storage = ArchiveStorage(root)
    monkeypatch.setenv("BPIM_HUMANS", '["dave"]')
    base = origin()
    with (
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as worker,
        Client(base, TOKENS["dave"]) as human,
    ):
        with service(database, base):
            fixture = populate_archive(owner, worker, human, database)
            case, other = fixture["case"], fixture["other"]
            conf_id = fixture["historical"]["id"]
            original = owner.show(case, fixture["historical"])
            newer = owner.show(case, fixture["current"])
            registration = fixture["registration"]
            digest = registration["digest"]
            locator = storage.blob_path(scope_id(case), digest)
            backup = tmp_path / "backup.blob"
            backup.write_bytes(BINARY_EVIDENCE)
            backup.chmod(0o600)
            closed = owner.close_case(case, "close", "archive source")
            before = cut_state(database, case)
            locator.unlink()
            refused("missing-blob", owner.seal_case, closed, "seal")
            assert cut_state(database, case) == before
            backup.write_bytes(b"wrong")
            wrong = operator_repair(database, root, case, registration, backup)
            assert wrong.returncode != 0 and "blob-mismatch" in wrong.stderr
            assert not locator.exists()
            backup.write_bytes(BINARY_EVIDENCE)
            correct = operator_repair(database, root, case, registration, backup)
            assert correct.returncode == 0
            assert locator.read_bytes() == BINARY_EVIDENCE
            assert cut_state(database, case) == before
            sealed = owner.seal_case(closed, "seal")
            identity, (tables, raw) = source_inventory(database, case)
            before = cut_state(database, case)
            locator.unlink()
            refused("missing-blob", owner.export_archive, sealed)
            pending = owner.archive_status(sealed)
            assert pending["status"] == "sealed-unexported"
            refused(
                "archive-not-exported",
                owner.archive,
                sealed,
                "verify",
                handle="a" * 64,
                inspection_digest="b" * 64,
                private_digest="c" * 64,
            )
            assert cut_state(database, case) == before
            wrong = operator_repair(database, root, case, registration, backup)
            assert wrong.returncode != 0 and "repair-identity-conflict" in wrong.stderr
            correct = operator_repair(
                database, root, case, registration, backup, sealed["cut"]
            )
            assert correct.returncode == 0 and locator.read_bytes() == BINARY_EVIDENCE
            assert cut_state(database, case) == before
            assert source_inventory(database, case)[0] == identity
            private_equal(source_inventory(database, case)[1], (tables, raw))
            refused("owner-required", human.export_archive, sealed, status=403)
            refused("owner-required", worker.export_archive, sealed, status=403)
            # Case B remains available, despite identical labels and request keys.
            other_grant = worker.claim(other, "held-claim", fixture["other_task"], 60)
            private_equal(
                worker.show(other, other_grant["attempt"])["body"]["inputs"],
                [fixture["other_input"]],
            )
            with ThreadPoolExecutor(max_workers=2) as pool:
                records = list(
                    pool.map(lambda _: owner.export_archive(sealed), range(2))
                )
            assert records[0] == records[1]
            record = records[0]
            assert record["status"] == "exported"
            assert cut_state(database, case) == before
            with ThreadPoolExecutor(max_workers=2) as pool:
                checks = list(
                    pool.map(lambda _: owner.verify_archive(sealed, record), range(2))
                )
            assert checks[0] == checks[1] and checks[0]["integrity_verified"]
            assert owner.archive_status(sealed) == checks[0]
            assert cut_state(database, case) == before
        with service(database, base):
            assert owner.export_archive(sealed) == checks[0]
            assert owner.verify_archive(sealed, record) == checks[0]
        # Stop the disposable PostgreSQL instance as well as the source service.
        # The copied directory must verify without any provider connection.
        subprocess.run(
            [
                "podman",
                "stop",
                "--time",
                "5",
                os.environ["BPIM_TEST_POSTGRES_CONTAINER"],
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        bundle = storage.bundle_path(record["locator"])
        inspection = bundle / "inspection"
        private = bundle / "private" / "resume.fernet"
        copied = tmp_path / "offline"
        shutil.copytree(inspection, copied)
        manifest = verify_inspection(copied, record["inspection"]["digest"])
        markers = [
            *TOKENS.values(),
            fixture["lint_grant"]["token"],
            fixture["held_grant"]["token"],
            conf_id,
            "other-case-marker",
            "private-marker",
        ]
        for path in copied.iterdir():
            require_absent(path.name.encode(), markers)
            require_absent(path.read_bytes(), markers)
            assert path.stat().st_mode & 0o777 == 0o644
        assert copied.stat().st_mode & 0o777 == 0o755
        assert private.stat().st_mode & 0o777 == 0o600
        assert private.parent.stat().st_mode & 0o777 == 0o700
        require_absent(canonical_json(record), markers)
        require_absent(canonical_json(manifest), markers)
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("BPIM_") and not key.startswith("PG")
        }
        output = subprocess.check_output(
            [
                Path(sys.executable).with_name("bpim"),
                "inspect",
                str(copied),
                "--expected-digest",
                record["inspection"]["digest"],
            ],
            env=env,
        )
        require_absent(output, markers)
        assert json.loads(output) == manifest
        payload = read_private_package(
            copied,
            private,
            key,
            expected_inspection_digest=record["inspection"]["digest"],
            expected_private_digest=record["resumable"]["digest"],
            expected_identity=identity,
        )
        private_equal(payload["tables"], tables)
        private_equal(payload["row_json"], raw)
        alias = next(
            alias
            for alias, entry in payload["aliases"].items()
            if entry["id"] == conf_id
        )
        ordinals = {
            revision: ordinal
            for ordinal, revision in payload["aliases"][alias]["revisions"].items()
        }
        older, head = ordinals[original["id"]["rev"]], ordinals[newer["id"]["rev"]]
        assert manifest["heads"][alias] == head and older != head
        projected = {(row["id"], row["rev"]): row for row in manifest["revisions"]}

        def public_pin(pin):
            resource_alias, entry = next(
                (alias, entry)
                for alias, entry in payload["aliases"].items()
                if entry["id"] == pin["id"]
            )
            revision_alias = next(
                ordinal
                for ordinal, revision in entry["revisions"].items()
                if revision == pin["rev"]
            )
            return {"id": resource_alias, "rev": revision_alias}

        def public_body(pin):
            ref = public_pin(pin)
            return projected[ref["id"], ref["rev"]]["body"]

        template = public_pin(fixture["first"]["template"])
        first_run, second_run = (
            public_pin(fixture["first"]["run"]),
            public_pin(fixture["second"]["run"]),
        )
        assert first_run != second_run
        for run in (fixture["first"], fixture["second"]):
            invocation = public_body(run["invocation"])
            assert invocation["definition"] == public_pin(fixture["definition"])
            assert invocation["template"] == template
            assert invocation["run"] == public_pin(run["run"])
            assert {
                entry["occurrence"]["id"] for entry in invocation["steps"].values()
            } == {
                public_pin(entry["occurrence"])["id"] for entry in run["steps"].values()
            }
        assert public_body(fixture["first"]["template"])["definition"] == public_pin(
            fixture["definition"]
        )
        definition_head = public_pin(fixture["newer_definition"])
        assert manifest["heads"][definition_head["id"]] == definition_head["rev"]
        outcome = public_body(fixture["lint_ack"]["outcome"])
        evidence = public_body(fixture["lint_ack"]["evidence"])
        assert outcome["verdict"] == evidence["verdict"] == "passed"
        assert outcome["evidence"] == public_pin(fixture["lint_ack"]["evidence"])
        assert evidence["attempt"] == public_pin(fixture["lint_grant"]["attempt"])
        assert public_body(fixture["lint_grant"]["attempt"])["inputs"] == [
            public_pin(fixture["first"]["steps"]["lint"]["input"])
        ]
        assert public_body(fixture["tombstone"])["previous"] == public_pin(
            fixture["disposable"]
        )
        assert public_body(fixture["decision"]["decision"])["decision"] == "approve"
        assert projected[alias, older]["body"]["inspection"]["data"] == {"number": 1}
        assert projected[alias, head]["body"]["inspection"]["data"] == {"number": 2}
        attempt_alias = next(
            alias
            for alias, entry in payload["aliases"].items()
            if entry["id"] == fixture["held_grant"]["attempt"]["id"]
        )
        attempt_revision = next(iter(payload["aliases"][attempt_alias]["revisions"]))
        assert projected[attempt_alias, attempt_revision]["body"]["inputs"] == [
            {"id": alias, "rev": older}
        ]
        private_rows = {
            (row["id"], row["rev"]): row["body"]
            for row in payload["tables"]["resource_revision"]
        }
        private_equal(private_rows[conf_id, original["id"]["rev"]], original["body"])
        private_equal(private_rows[conf_id, newer["id"]["rev"]], newer["body"])
        private_equal(
            next(row for row in payload["tables"]["resource"] if row["id"] == conf_id)[
                "rev"
            ],
            newer["id"]["rev"],
        )
        assert any(path.read_bytes() == BINARY_EVIDENCE for path in copied.iterdir())
        assert (
            len(
                [
                    row
                    for row in manifest["revisions"]
                    if row["type"] == "bpim/process-run"
                ]
            )
            >= 3
        )
        completion_count = len(payload["tables"]["completion"])
        assert completion_count == 1
        assert len(payload["tables"]["blob"]) == 2
        assert len(manifest["blobs"]) == 2
        assert (
            next(
                blob
                for blob in manifest["blobs"]
                if blob["digest"] == fixture["withheld_digest"]
            )["member"]
            is None
        )
        from bpim.private_archive import payload_blobs

        private_equal(
            payload_blobs(payload)[fixture["withheld_digest"]].hex(),
            fixture["withheld_bytes"].hex(),
        )
        assert record["locator"] == archive_locator(identity)


def test_export_populated_preledger_baseline(
    predecessor_database,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    key = key_config(tmp_path, monkeypatch)
    base = origin()
    dsn = install_predecessor(predecessor_database, 3, base)
    storage = ArchiveStorage(Path(os.environ["BPIM_ARCHIVE_ROOT"]))
    case_id = "00000000-0000-4000-8000-000000000013"
    with service(dsn, base), Client(base, TOKENS["alice"]) as owner:
        case = owner.open(case_id)
        sealed = owner.seal_case(
            owner.close_case(case, "closed", "baseline archive"), "seal"
        )
        identity, (tables, raw) = source_inventory(dsn, case)
        exported = owner.export_archive(sealed)
        assert owner.verify_archive(sealed, exported)["integrity_verified"]
    bundle = storage.bundle_path(exported["locator"])
    manifest = verify_inspection(
        bundle / "inspection", exported["inspection"]["digest"]
    )
    assert manifest["frames"][0]["kind"] == "baseline"
    assert manifest["frames"][0]["detail"]["history_order"] == "unavailable"
    payload = read_private_package(
        bundle / "inspection",
        bundle / "private" / "resume.fernet",
        key,
        expected_identity=identity,
        expected_private_digest=exported["resumable"]["digest"],
    )
    private_equal(payload["tables"], tables)
    private_equal(payload["row_json"], raw)
    completion_count = len(payload["tables"]["completion"])
    assert completion_count == 1
