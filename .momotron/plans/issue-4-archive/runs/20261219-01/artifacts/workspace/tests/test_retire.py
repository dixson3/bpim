"""Conditional retirement through the public API, with independent purge witnesses."""

import os
import shutil
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import httpx
import psycopg
import pytest
from archive_fixture import BINARY_EVIDENCE, populate_archive
from test_archive import key_config, private_equal, source_inventory
from test_fence import direct_append, wait_for_lock
from test_integration import (  # noqa: F401
    TOKENS,
    arrangement,
    database,
    role_dsn,
    service,
)
from test_restore import (
    AUTHORITIES,
    archive_arguments,
    assert_restored_inventory,
    destination_database,
    destination_service,
    read_pins,
    read_workflow,
    replay,
    second_completion,
    snapshot_database,
    verify_copy,
)
from test_workflow import connect, origin, refused, scope_id

from bpim.archive_storage import ArchiveError, ArchiveStorage, sha256
from bpim.client import Client
from bpim.private_archive import encrypt_payload, load_cipher, read_private_package
from bpim.restore import destination_id, restore_archive

# Independently enumerate the two schemas, including relations omitted from
# the portable archive. Each witness is a sorted list of hashes of raw rows.
LIVE_SCOPE = (
    "resource",
    "resource_revision",
    "direct_revision",
    "lease",
    "historical_lease",
    "completion",
    "blob",
    "journal",
    "scope_counter",
)
LIVE_REGISTRY = ("worker", "workflow_request")
RETAINED_REGISTRY = (
    "create_request",
    "lifecycle_request",
    "archive_catalog",
    "restore_verification",
    "restored_from",
    "activation_request",
)
GLOBAL_REGISTRY = ("installation", "migration")


def scoped_rows(dsn, case):
    relations = {
        **{("bpim_scopes", name): "scope_id" for name in LIVE_SCOPE},
        ("bpim_scopes", "scope"): "id",
        **{
            ("bpim_registry", name): "case_id"
            for name in (*LIVE_REGISTRY, *RETAINED_REGISTRY, "retirement_intent")
        },
        ("bpim_registry", "casefile"): "id",
        **{("bpim_registry", name): None for name in GLOBAL_REGISTRY},
    }
    with arrangement(dsn) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        actual = conn.execute("""
            SELECT schemaname, tablename FROM pg_tables
            WHERE schemaname IN ('bpim_scopes', 'bpim_registry')
        """).fetchall()
        assert {(row["schemaname"], row["tablename"]) for row in actual} == set(
            relations
        )
        rows = conn.execute(
            """
            SELECT 'scope' AS relation, md5(t::text) AS digest FROM bpim_scopes.scope t WHERE id = %(scope)s
            UNION ALL SELECT 'resource', md5(t::text) FROM bpim_scopes.resource t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'resource_revision', md5(t::text) FROM bpim_scopes.resource_revision t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'direct_revision', md5(t::text) FROM bpim_scopes.direct_revision t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'lease', md5(t::text) FROM bpim_scopes.lease t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'historical_lease', md5(t::text) FROM bpim_scopes.historical_lease t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'completion', md5(t::text) FROM bpim_scopes.completion t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'blob', md5(t::text) FROM bpim_scopes.blob t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'journal', md5(t::text) FROM bpim_scopes.journal t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'scope_counter', md5(t::text) FROM bpim_scopes.scope_counter t WHERE scope_id = %(scope)s
            UNION ALL SELECT 'worker', md5(t::text) FROM bpim_registry.worker t WHERE case_id = %(case)s
            UNION ALL SELECT 'workflow_request', md5(t::text) FROM bpim_registry.workflow_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'create_request', md5(t::text) FROM bpim_registry.create_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'lifecycle_request', md5(t::text) FROM bpim_registry.lifecycle_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'archive_catalog', md5(t::text) FROM bpim_registry.archive_catalog t WHERE case_id = %(case)s
            UNION ALL SELECT 'restore_verification', md5(t::text) FROM bpim_registry.restore_verification t WHERE case_id = %(case)s
            UNION ALL SELECT 'restored_from', md5(t::text) FROM bpim_registry.restored_from t WHERE case_id = %(case)s
            UNION ALL SELECT 'activation_request', md5(t::text) FROM bpim_registry.activation_request t WHERE case_id = %(case)s
            UNION ALL SELECT 'retirement_intent', md5(t::text) FROM bpim_registry.retirement_intent t WHERE case_id = %(case)s
            UNION ALL SELECT 'casefile', md5(t::text) FROM bpim_registry.casefile t WHERE id = %(case)s
            UNION ALL SELECT 'installation', md5(t::text) FROM bpim_registry.installation t
            UNION ALL SELECT 'migration', md5(t::text) FROM bpim_registry.migration t
            ORDER BY relation, digest
        """,
            {"scope": scope_id(case), "case": case["id"]},
        ).fetchall()
    result = {name: [] for _, name in relations}
    for row in rows:
        result[row["relation"]].append(row["digest"])
    return result


def retirement_intent(dsn, case):
    with arrangement(dsn) as conn:
        return conn.execute(
            "SELECT * FROM bpim_registry.retirement_intent WHERE case_id = %s",
            (case["id"],),
        ).fetchone()


def descriptor(case):
    return {key: case[key] for key in ("id", "address", "generation", "state")}


def object_hashes(storage, case):
    folder = storage.objects / sha256(scope_id(case).encode())
    return (
        {item.name: sha256(item.read_bytes()) for item in folder.iterdir()}
        if folder.exists()
        else {}
    )


def bundle_hashes(bundle):
    return {
        str(item.relative_to(bundle)): sha256(item.read_bytes())
        for item in bundle.rglob("*")
        if item.is_file()
    }


def retire_args(record):
    return {
        "handle": record["handle"],
        "locator": record["locator"],
        "inspection_digest": record["inspection"]["digest"],
        "private_digest": record["resumable"]["digest"],
    }


def retire(owner, case, record, key, **changes):
    return owner.archive(
        case, "retire", request_id=key, **{**retire_args(record), **changes}
    )


def no_catalog(case, cut=1):
    identity = {**case, "scope_id": scope_id(case), "cut": cut}
    record = {
        "handle": "1" * 64,
        "locator": "1" * 64,
        "inspection": {"digest": "2" * 64},
        "resumable": {"digest": "3" * 64},
    }
    return identity, record


def prepare_source(dsn, owner, worker, human):
    fixture = populate_archive(owner, worker, human, dsn)
    second_completion(worker, fixture)
    # Make direct history nonempty as well as the resource revision history.
    direct = owner.put_revision(
        fixture["case"], "direct-seed", "direct-seed", "input", {}
    )
    with connect(dsn) as conn:
        direct_append(conn, fixture["case"], direct, str(uuid4()))
    other_grant = worker.claim(
        fixture["other"], "held-claim", fixture["other_task"], 3600
    )
    return fixture, other_grant


def progress_other(worker, fixture, grant, key):
    worker.heartbeat(fixture["other"], key, fixture["other_task"]["id"], grant, 3600)
    private_equal(
        worker.show(fixture["other"], grant["attempt"])["body"]["inputs"],
        [fixture["other_input"]],
    )


def restore_copy(dest_dsn, dest_root, bundle, key, dest_base, identity, record):
    target = destination_id(role_dsn(dest_dsn, "bpim_import"))
    restored = restore_archive(
        role_dsn(dest_dsn, "bpim_import"),
        dest_root,
        bundle,
        key,
        target,
        dest_base,
        **archive_arguments(identity, record),
        authorities=AUTHORITIES,
    )
    return target, restored


def expected_ack(sealed, record):
    return {
        "id": sealed["id"],
        "address": sealed["address"],
        "scope_id": sealed["scope_id"],
        "generation": sealed["generation"],
        "cut": sealed["cut"],
        "state": "retired",
        **retire_args(record),
        "source_objects": "reclaimed-after-commit",
    }


def assert_intent(dsn, sealed, record, key, *, committed=False, cleaned=False):
    intent = retirement_intent(dsn, sealed)
    assert intent is not None
    private_equal(
        {name: intent[name] for name in ("case_id", "scope_id", "generation", "cut")},
        {
            "case_id": sealed["id"],
            **{name: sealed[name] for name in ("scope_id", "generation", "cut")},
        },
    )
    private_equal(
        {
            name: intent[name]
            for name in (
                "principal",
                "request_id",
                "locator",
                "inspection_digest",
                "private_digest",
            )
        },
        {
            "principal": "alice",
            "request_id": key,
            **{
                name: value
                for name, value in retire_args(record).items()
                if name != "handle"
            },
        },
    )
    private_equal(
        intent["arguments"],
        {
            **{name: sealed[name] for name in ("scope_id", "generation", "cut")},
            **retire_args(record),
        },
    )
    private_equal(intent["result"], expected_ack(sealed, record) if committed else None)
    assert intent["cleanup_completed"] is cleaned
    return intent


def assert_uncommitted(dsn, sealed, before, storage, source_objects, *, pending=False):
    rows = scoped_rows(dsn, sealed)
    if pending:
        assert len(rows["retirement_intent"]) == 1
        rows["retirement_intent"] = []
    assert rows == before
    assert object_hashes(storage, sealed) == source_objects


def assert_purged(dsn, sealed, before):
    rows = scoped_rows(dsn, sealed)
    for name in (*LIVE_SCOPE, *LIVE_REGISTRY):
        assert rows[name] == [], name
    for name in ("scope", *RETAINED_REGISTRY, *GLOBAL_REGISTRY):
        assert rows[name] == before[name], name
    assert len(rows["casefile"]) == len(rows["retirement_intent"]) == 1
    with arrangement(dsn) as conn:
        terminal = conn.execute(
            "SELECT id, address, scope_id, state, generation, cut FROM bpim_registry.casefile WHERE id = %s",
            (sealed["id"],),
        ).fetchone()
    private_equal(
        terminal,
        {
            **{
                name: sealed[name]
                for name in ("id", "address", "scope_id", "generation", "cut")
            },
            "state": "retired",
        },
    )


def assert_terminal(owner, dsn, sealed, record, key):
    ack = expected_ack(sealed, record)
    private_equal(owner.retire_case(sealed, record, key), ack)
    assert_intent(dsn, sealed, record, key, committed=True, cleaned=True)
    status = owner.archive_status(sealed)
    private_equal(
        {
            name: status[name]
            for name in (
                "locator",
                "handle",
                "inspection",
                "resumable",
                "integrity_verified",
                "restore_verified",
            )
        },
        {
            name: record[name]
            for name in (
                "locator",
                "handle",
                "inspection",
                "resumable",
                "integrity_verified",
                "restore_verified",
            )
        },
    )
    assert status["status"] == status["state"] == "retired"
    assert status["cleanup_completed"] is True
    terminal = {**descriptor(sealed), "state": "retired"}
    private_equal(owner.open(sealed["id"]), terminal)
    private_equal(owner.create("archive-A", "Archive source A"), terminal)
    return ack


def test_retirement_admission_races_and_retained_archive(
    database,  # noqa: F811
    tmp_path,
    monkeypatch,
):
    key_file = key_config(tmp_path, monkeypatch)
    root = Path(os.environ["BPIM_ARCHIVE_ROOT"])
    storage = ArchiveStorage(root)
    monkeypatch.setenv("BPIM_HUMANS", '["dave", "erin"]')
    monkeypatch.setitem(TOKENS, "erin", "test-erin-secret")
    base = origin()
    with (
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as worker,
        Client(base, TOKENS["dave"]) as human,
        Client(base, TOKENS["erin"]) as other_human,
        Client(base, TOKENS["carol"]) as outsider,
    ):
        with service(database, base):
            fixture, other_grant = prepare_source(database, owner, worker, human)
            case, other = fixture["case"], fixture["other"]
            source_objects = object_hashes(storage, case)
            other_objects = object_hashes(storage, other)
            shared_digest = fixture["registration"]["digest"]
            assert source_objects == {
                shared_digest: sha256(BINARY_EVIDENCE),
                fixture["withheld_digest"]: sha256(fixture["withheld_bytes"]),
            }
            assert other_objects == {shared_digest: sha256(BINARY_EVIDENCE)}
            assert storage.blob_path(
                scope_id(case), shared_digest
            ) != storage.blob_path(scope_id(other), shared_digest)

            def refuse_unchanged(code, target, record, **changes):
                before = scoped_rows(database, target)
                before_other = scoped_rows(database, other)
                refused(code, retire, owner, target, record, "retire", **changes)
                assert scoped_rows(database, target) == before
                assert scoped_rows(database, other) == before_other
                assert retirement_intent(database, target) is None

            active, fake = no_catalog(case)
            refuse_unchanged("invalid-archive-cut", active, fake)
            # Reproduce the over-limit admission fixture from the seal tests.
            large = owner.create("large", "Large aggregate")
            for index in range(4):
                owner.put_revision(
                    large,
                    f"large-{index}",
                    f"large-{index}",
                    "input",
                    {"data": "x" * 100_000},
                )
            large_closed = owner.close_case(large, "close", "oversized")
            large_before = scoped_rows(database, large)
            refused("archive-size-limit", owner.seal_case, large_closed, "seal")
            assert scoped_rows(database, large) == large_before
            oversized, fake_large = no_catalog(large_closed)
            refuse_unchanged("invalid-archive-cut", oversized, fake_large)
            closed = owner.close_case(case, "close", "archive source")
            invalid_closed, fake = no_catalog(closed)
            refuse_unchanged("invalid-archive-cut", invalid_closed, fake)
            sealed = owner.seal_case(closed, "seal")
            identity, inventory = source_inventory(database, case)
            expected_pins = read_pins(owner, sealed, inventory[0])

            live_blob = storage.blob_path(scope_id(case), shared_digest)
            hidden_blob = tmp_path / "hidden-source-blob"
            live_blob.rename(hidden_blob)
            try:
                before_missing = scoped_rows(database, sealed)
                refused("missing-blob", owner.export_archive, sealed)
                assert owner.archive_status(sealed)["status"] == "sealed-unexported"
                assert scoped_rows(database, sealed) == before_missing
                refuse_unchanged("archive-verification-required", sealed, fake)
            finally:
                hidden_blob.rename(live_blob)
            assert object_hashes(storage, case) == source_objects
            record = owner.export_archive(sealed)
            refuse_unchanged("archive-verification-required", sealed, record)
            checked = owner.verify_archive(sealed, record)
            assert checked["integrity_verified"] and not checked["restore_verified"]
            refuse_unchanged("archive-verification-required", sealed, checked)
            bundle = storage.bundle_path(record["locator"])
            archived_bytes = bundle_hashes(bundle)
            progress_other(worker, fixture, other_grant, "before-restore")

            with destination_database(tmp_path) as (dest_dsn, dest_root):
                dest_base = origin()
                target = destination_id(role_dsn(dest_dsn, "bpim_import"))
                # A genuine authenticated private package omitting the accepted
                # completion cannot pass the predecessor restore validation.
                payload = read_private_package(
                    bundle / "inspection",
                    bundle / "private" / "resume.fernet",
                    key_file,
                    expected_inspection_digest=record["inspection"]["digest"],
                    expected_private_digest=record["resumable"]["digest"],
                    expected_identity=identity,
                )
                forged = deepcopy(payload)
                forged["tables"]["completion"] = []
                forged["row_json"]["completion"] = []
                forged_bundle = tmp_path / "omitted-completion"
                shutil.copytree(bundle, forged_bundle)
                ciphertext = encrypt_payload(forged, load_cipher(key_file))
                (forged_bundle / "private" / "resume.fernet").write_bytes(ciphertext)
                destination_before = snapshot_database(dest_dsn)
                with pytest.raises(ArchiveError) as failure:
                    restore_archive(
                        role_dsn(dest_dsn, "bpim_import"),
                        dest_root,
                        forged_bundle,
                        key_file,
                        target,
                        dest_base,
                        identity,
                        record["inspection"]["digest"],
                        sha256(ciphertext),
                        authorities=AUTHORITIES,
                    )
                assert failure.value.code == "completion-inventory"
                assert snapshot_database(dest_dsn) == destination_before
                with pytest.raises(ArchiveError):
                    verify_copy(
                        database,
                        dest_dsn,
                        root,
                        dest_root,
                        key_file,
                        target,
                        identity,
                        record,
                    )
                private_equal(owner.archive_status(sealed), checked)
                refuse_unchanged("archive-verification-required", sealed, checked)
                _, restored = restore_copy(
                    dest_dsn, dest_root, bundle, key_file, dest_base, identity, record
                )
                assert_restored_inventory(dest_dsn, restored, identity, inventory)
                proof = verify_copy(
                    database,
                    dest_dsn,
                    root,
                    dest_root,
                    key_file,
                    target,
                    identity,
                    record,
                )
                assert proof["restore_verified"]
                private_equal(owner.archive_status(sealed), proof)
                before = scoped_rows(database, sealed)
                before_other = scoped_rows(database, other)

                for caller, code, status in (
                    (worker, "owner-required", 403),
                    (human, "owner-required", 403),
                    (other_human, "resource-not-found", 404),
                    (outsider, "resource-not-found", 404),
                ):
                    refused(
                        code, caller.retire_case, sealed, proof, "roles", status=status
                    )
                for change, code, status in (
                    ({"cut": sealed["cut"] + 1}, "invalid-archive-cut", 409),
                    ({"generation": sealed["generation"] + 1}, "stale-generation", 409),
                    ({"scope_id": scope_id(other)}, "resource-not-found", 404),
                    ({"handle": "a" * 64}, "archive-identity-conflict", 409),
                    ({"locator": "a" * 64}, "archive-identity-conflict", 409),
                    ({"inspection_digest": "a" * 64}, "archive-identity-conflict", 409),
                    ({"private_digest": "a" * 64}, "archive-identity-conflict", 409),
                ):
                    refused(
                        code,
                        retire,
                        owner,
                        sealed,
                        proof,
                        "mismatch",
                        status=status,
                        **change,
                    )
                # A's genuine handle and cut must not expose or retire B, even
                # when its id is substituted into the original request.
                wrong_case = {**sealed, "id": other["id"]}
                refused(
                    "resource-not-found",
                    owner.retire_case,
                    wrong_case,
                    proof,
                    "plan",
                    status=404,
                )
                refused(
                    "resource-not-found", owner.archive_status, wrong_case, status=404
                )
                refused(
                    "resource-not-found",
                    owner.verify_archive,
                    wrong_case,
                    proof,
                    status=404,
                )
                refused(
                    "invalid-archive-cut",
                    retire,
                    owner,
                    wrong_case,
                    proof,
                    "plan",
                    scope_id=scope_id(other),
                )
                assert scoped_rows(database, sealed) == before
                assert scoped_rows(database, other) == before_other
                assert retirement_intent(database, sealed) is None
                assert retirement_intent(database, other) is None

                # The immutable registered locator and bytes must be reopened
                # even after a successful integrity and independent verification.
                hidden_bundle = tmp_path / "hidden-bundle"
                bundle.rename(hidden_bundle)
                try:
                    refused(
                        "storage-unavailable",
                        owner.retire_case,
                        sealed,
                        proof,
                        "missing",
                    )
                    assert_uncommitted(
                        database, sealed, before, storage, source_objects
                    )
                finally:
                    hidden_bundle.rename(bundle)
                manifest = bundle / "inspection" / "manifest.edn"
                hidden_manifest = tmp_path / "hidden-manifest"
                manifest.rename(hidden_manifest)
                try:
                    refused(
                        "missing-member",
                        owner.retire_case,
                        sealed,
                        proof,
                        "missing-member",
                    )
                    assert_uncommitted(
                        database, sealed, before, storage, source_objects
                    )
                finally:
                    hidden_manifest.rename(manifest)
                for path, code in (
                    (bundle / "inspection" / "manifest.edn", "digest-mismatch"),
                    (bundle / "private" / "resume.fernet", "private-digest-mismatch"),
                ):
                    original = path.read_bytes()
                    try:
                        path.write_bytes(original + b"corruption")
                        refused(code, owner.retire_case, sealed, proof, "altered")
                        assert_uncommitted(
                            database, sealed, before, storage, source_objects
                        )
                    finally:
                        path.write_bytes(original)
                live_blob.rename(hidden_blob)
                try:
                    refused(
                        "missing-blob",
                        owner.retire_case,
                        sealed,
                        proof,
                        "missing-source",
                    )
                    assert scoped_rows(database, sealed) == before
                finally:
                    hidden_blob.rename(live_blob)
                assert_uncommitted(database, sealed, before, storage, source_objects)
                assert bundle_hashes(bundle) == archived_bytes
                assert scoped_rows(database, other) == before_other
                progress_other(worker, fixture, other_grant, "before-retire-race")
                before_other = scoped_rows(database, other)

                # Both retirement keys already have meaning in #2's workflow
                # namespace. Concurrent verification must serialize with purge.
                barrier = Barrier(3)

                def compete(request_id):
                    barrier.wait(timeout=10)
                    try:
                        return owner.retire_case(sealed, proof, request_id)
                    except httpx.HTTPStatusError as exc:
                        assert exc.response.status_code == 409
                        assert exc.response.json()["code"] == "request-conflict"
                        return None

                def reverify():
                    barrier.wait(timeout=10)
                    try:
                        return verify_copy(
                            database,
                            dest_dsn,
                            root,
                            dest_root,
                            key_file,
                            target,
                            identity,
                            record,
                        )
                    except ArchiveError as exc:
                        assert exc.code == "archive-identity-conflict"
                        return None

                with ThreadPoolExecutor(max_workers=3) as pool:
                    competing = {
                        key: pool.submit(compete, key) for key in ("plan", "input-old")
                    }
                    verifying = pool.submit(reverify)
                    acks = {
                        key: future.result(timeout=30)
                        for key, future in competing.items()
                    }
                    repeated_proof = verifying.result(timeout=30)
                winners = [key for key, ack in acks.items() if ack is not None]
                assert len(winners) == 1
                winner = winners[0]
                private_equal(acks[winner], expected_ack(sealed, proof))
                if repeated_proof is not None:
                    private_equal(repeated_proof, proof)
                assert_purged(database, sealed, before)
                assert scoped_rows(database, other) == before_other
                assert not (storage.objects / sha256(scope_id(case).encode())).exists()
                assert object_hashes(storage, other) == other_objects
                assert bundle_hashes(bundle) == archived_bytes
                assert_terminal(owner, database, sealed, proof, winner)
                denied_key = next(key for key in competing if key != winner)
                refused(
                    "request-conflict", owner.retire_case, sealed, proof, denied_key
                )
                refused(
                    "request-conflict",
                    retire,
                    owner,
                    sealed,
                    proof,
                    winner,
                    handle="d" * 64,
                )
                # The old #2 receipt still replays under B's own namespace.
                other_plan = owner.show(other, {"id": "plan"})["id"]
                private_equal(
                    owner.put_revision(
                        other, "plan", "plan", "plan", {"private": "other-case-marker"}
                    ),
                    other_plan,
                )
                assert scoped_rows(database, other) == before_other
                progress_other(worker, fixture, other_grant, "after-retire-race")

        # Restart and require both stable factory identity and the original
        # retirement receipt; stale workflow and lease requests cannot replay.
        with service(database, base):
            ack = assert_terminal(owner, database, sealed, proof, winner)
            assert ack["address"] == case["address"]
            after = scoped_rows(database, sealed)
            refused(
                "resource-not-found",
                owner.show,
                case,
                fixture["historical"],
                status=404,
            )
            refused("resource-not-found", owner.ready, case, status=404)
            refused("resource-not-found", worker.ready, case, status=404)
            refused(
                "resource-not-found",
                owner.put_revision,
                case,
                "plan",
                "plan",
                "plan",
                {"formula_pins": [fixture["definition"]]},
                status=404,
            )
            refused(
                "resource-not-found",
                worker.claim,
                case,
                "held-claim",
                fixture["held"],
                3600,
                status=404,
            )
            refused(
                "resource-not-found",
                worker.complete,
                case,
                "lint-complete",
                fixture["lint"]["id"],
                fixture["lint_grant"],
                fixture["lint_submission"],
                status=404,
            )
            refused(
                "resource-not-found",
                worker.heartbeat,
                case,
                "stale-heartbeat",
                fixture["held"]["id"],
                fixture["held_grant"],
                60,
                status=404,
            )
            refused(
                "resource-not-found",
                worker.release,
                case,
                "stale-release",
                fixture["held"]["id"],
                fixture["held_grant"],
                status=404,
            )
            assert all(item["case"]["id"] != case["id"] for item in worker.candidates())
            for altered in (
                {"generation": sealed["generation"] + 1},
                {"cut": sealed["cut"] + 1},
                {"scope_id": scope_id(other)},
            ):
                refused(
                    "request-conflict", retire, owner, sealed, proof, winner, **altered
                )
            before_other = scoped_rows(database, other)
            refused(
                "resource-not-found",
                owner.retire_case,
                wrong_case,
                proof,
                winner,
                status=404,
            )
            assert scoped_rows(database, other) == before_other
            refused("request-conflict", owner.create, "archive-A", "Changed title")
            assert scoped_rows(database, sealed) == after
            fresh = owner.create("archive-A-fresh", "Archive source A")
            assert fresh["id"] != case["id"] and fresh["address"] != case["address"]
            owner.put_revision(fresh, "plan", "plan", "plan", {})
            refused("resource-not-found", owner.show, case, {"id": "plan"}, status=404)
            assert_terminal(owner, database, sealed, proof, winner)
            terminal_catalog = owner.archive_status(sealed)
            progress_other(worker, fixture, other_grant, "after-restart")
            assert object_hashes(storage, other) == other_objects

        # Retrieve A's exact archived bytes from the retained terminal catalog
        # and import them into another empty installation after source purge.
        bundle = storage.bundle_path(terminal_catalog["locator"])
        assert bundle_hashes(bundle) == archived_bytes
        new_destination = tmp_path / "post-retirement"
        new_destination.mkdir()
        transported = new_destination / "bundle"
        shutil.copytree(bundle, transported)
        with destination_database(new_destination) as (dest_dsn, dest_root):
            dest_base = origin()
            _, restored = restore_copy(
                dest_dsn, dest_root, transported, key_file, dest_base, identity, record
            )
            assert_restored_inventory(dest_dsn, restored, identity, inventory)
            credentials = {name: f"retired-restored-{uuid4().hex}" for name in TOKENS}
            with (
                destination_service(
                    dest_dsn, dest_base, dest_root, monkeypatch, credentials
                ) as creds,
                Client(dest_base, creds["alice"]) as restored_owner,
                Client(dest_base, creds["bob"]) as restored_worker,
                Client(dest_base, creds["dave"]) as restored_human,
            ):
                private_equal(
                    read_pins(restored_owner, restored, inventory[0]), expected_pins
                )
                read_workflow(restored_owner, restored, fixture)
                replay(
                    restored_owner, restored_worker, restored_human, restored, fixture
                )
            assert object_hashes(ArchiveStorage(dest_root), restored) == source_objects


@contextmanager
def pause_mid_purge(dsn):
    # A's workflow receipt deletion and journal deletion have both run when
    # the statement trigger waits. Another connection must still see all rows.
    with arrangement(dsn) as conn:
        conn.execute("""
            CREATE FUNCTION bpim_scopes.test_pause_purge() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_advisory_xact_lock(884493); RETURN NULL; END $$;
            CREATE TRIGGER pause_purge AFTER DELETE ON bpim_scopes.journal
            FOR EACH STATEMENT EXECUTE FUNCTION bpim_scopes.test_pause_purge();
        """)
    try:
        with arrangement(dsn) as barrier:
            barrier.execute("SELECT pg_advisory_xact_lock(884493)")
            try:
                yield
            finally:
                barrier.rollback()
    finally:
        with arrangement(dsn) as conn:
            conn.execute("""
                DROP TRIGGER pause_purge ON bpim_scopes.journal;
                DROP FUNCTION bpim_scopes.test_pause_purge();
            """)


@pytest.mark.parametrize(
    "stage, phase",
    [
        ("retire-before-verification", "unstarted"),
        ("retire-before-intent", "unstarted"),
        ("retire-after-intent", "pending"),
        ("retire-mid-purge", "pending"),
        ("retire-before-commit", "pending"),
        ("retire-after-commit", "committed"),
        ("retire-exit-after-intent", "pending"),
        ("retire-exit-after-commit", "committed"),
        ("retire-exit-after-cleanup", "cleaned"),
    ],
)
def test_retirement_restart_boundaries(database, tmp_path, monkeypatch, stage, phase):  # noqa: F811
    key_file = key_config(tmp_path, monkeypatch)
    root = Path(os.environ["BPIM_ARCHIVE_ROOT"])
    storage = ArchiveStorage(root)
    monkeypatch.setenv("BPIM_HUMANS", '["dave"]')
    base = origin()
    request_id = "retire-original"
    with (
        Client(base, TOKENS["alice"]) as owner,
        Client(base, TOKENS["bob"]) as worker,
        Client(base, TOKENS["dave"]) as human,
    ):
        with service(database, base):
            fixture, other_grant = prepare_source(database, owner, worker, human)
            case, other = fixture["case"], fixture["other"]
            sealed = owner.seal_case(
                owner.close_case(case, "close", "archive source"), "seal"
            )
            identity, _ = source_inventory(database, sealed)
            record = owner.verify_archive(sealed, owner.export_archive(sealed))
            bundle = storage.bundle_path(record["locator"])
            with destination_database(tmp_path) as (dest_dsn, dest_root):
                target, _ = restore_copy(
                    dest_dsn, dest_root, bundle, key_file, origin(), identity, record
                )
                proof = verify_copy(
                    database,
                    dest_dsn,
                    root,
                    dest_root,
                    key_file,
                    target,
                    identity,
                    record,
                )
            assert proof["restore_verified"]
            progress_other(worker, fixture, other_grant, "before-interruption")
        before = scoped_rows(database, sealed)
        before_other = scoped_rows(database, other)
        source_objects = object_hashes(storage, sealed)
        other_objects = object_hashes(storage, other)
        archived_bytes = bundle_hashes(bundle)
        for name in (*LIVE_SCOPE, *LIVE_REGISTRY):
            if name != "historical_lease":
                assert before[name], name
        assert before["retirement_intent"] == []
        intent = None
        with service(database, base, fail_request=stage):
            if stage.startswith("retire-exit-"):
                with pytest.raises(httpx.TransportError):
                    owner.retire_case(sealed, proof, request_id)
                # The failure is a process exit, witnessed independently by the
                # loss of the actual HTTP health listener before context exit.
                with pytest.raises(httpx.ConnectError):
                    httpx.get(f"{base}/health", timeout=2)
            elif stage == "retire-mid-purge":
                with ThreadPoolExecutor(max_workers=1) as pool:
                    with pause_mid_purge(database):
                        interrupted = pool.submit(
                            refused,
                            "temporarily-unavailable",
                            owner.retire_case,
                            sealed,
                            proof,
                            request_id,
                            status=503,
                        )
                        wait_for_lock(database, "%bpim_registry.purge_retirement%")
                        assert_uncommitted(
                            database,
                            sealed,
                            before,
                            storage,
                            source_objects,
                            pending=True,
                        )
                        assert_intent(database, sealed, proof, request_id)
                        private_equal(owner.open(case["id"]), descriptor(sealed))
                        private_equal(
                            owner.show(case, fixture["historical"])["body"],
                            fixture["first_body"],
                        )
                        assert scoped_rows(database, other) == before_other
                        progress_other(worker, fixture, other_grant, "during-purge")
                        before_other = scoped_rows(database, other)
                    interrupted.result(timeout=20)
            else:
                refused(
                    "temporarily-unavailable",
                    owner.retire_case,
                    sealed,
                    proof,
                    request_id,
                    status=503,
                )
            if phase == "unstarted":
                assert_uncommitted(database, sealed, before, storage, source_objects)
                assert retirement_intent(database, sealed) is None
            elif phase == "pending":
                assert_uncommitted(
                    database, sealed, before, storage, source_objects, pending=True
                )
                intent = assert_intent(database, sealed, proof, request_id)
            else:
                assert_purged(database, sealed, before)
                assert_intent(
                    database,
                    sealed,
                    proof,
                    request_id,
                    committed=True,
                    cleaned=phase == "cleaned",
                )
                if phase == "cleaned":
                    assert not (
                        storage.objects / sha256(scope_id(sealed).encode())
                    ).exists()
                else:
                    # SQL deletion has committed, but interruption preceded cleanup.
                    assert object_hashes(storage, sealed) == source_objects
            assert scoped_rows(database, other) == before_other
            assert object_hashes(storage, other) == other_objects
            assert bundle_hashes(bundle) == archived_bytes

        with service(database, base):
            progress_other(worker, fixture, other_grant, "after-interruption")
            before_other = scoped_rows(database, other)
            if phase == "pending":
                private_equal(owner.archive_status(sealed), proof)
                refused(
                    "request-conflict",
                    owner.retire_case,
                    sealed,
                    proof,
                    "different-key",
                )
                refused(
                    "request-conflict",
                    retire,
                    owner,
                    sealed,
                    proof,
                    request_id,
                    private_digest="f" * 64,
                )
                assert_uncommitted(
                    database, sealed, before, storage, source_objects, pending=True
                )
                private_equal(retirement_intent(database, sealed), intent)
            if phase in ("committed", "cleaned"):
                status = owner.archive_status(sealed)
                assert status["state"] == status["status"] == "retired"
                assert status["cleanup_completed"] is (phase == "cleaned")
                terminal = {**descriptor(sealed), "state": "retired"}
                private_equal(owner.open(case["id"]), terminal)
                private_equal(owner.create("archive-A", "Archive source A"), terminal)
                refused(
                    "resource-not-found",
                    owner.show,
                    case,
                    fixture["historical"],
                    status=404,
                )
            if stage == "retire-exit-after-intent":
                # A pending intent is durable but cannot grant the runtime role
                # ordinary DML authority or alter the sealed scope by itself.
                with connect(database) as runtime:
                    role = runtime.execute("SELECT current_user AS role").fetchone()
                    assert role is not None and role["role"] == "bpim_app"
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        runtime.execute(
                            "UPDATE bpim_registry.casefile SET state = 'retiring' WHERE id = %s",
                            (case["id"],),
                        )
                    runtime.rollback()
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        runtime.execute(
                            "UPDATE bpim_registry.retirement_intent SET cleanup_completed = true WHERE case_id = %s",
                            (case["id"],),
                        )
                    runtime.rollback()
                    with pytest.raises(psycopg.errors.InsufficientPrivilege):
                        runtime.execute(
                            "DELETE FROM bpim_registry.retirement_intent WHERE case_id = %s",
                            (case["id"],),
                        )
                    runtime.rollback()
                    with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                        runtime.execute(
                            "DELETE FROM bpim_scopes.lease WHERE scope_id = %s",
                            (scope_id(case),),
                        )
                    runtime.rollback()
                assert_uncommitted(
                    database, sealed, before, storage, source_objects, pending=True
                )
                private_equal(retirement_intent(database, sealed), intent)
                # The registered immutable archive is temporarily inaccessible
                # after a real process crash. Retry must re-open and recheck it.
                hidden = tmp_path / "unavailable-registered-locator"
                bundle.rename(hidden)
                try:
                    refused(
                        "storage-unavailable",
                        owner.retire_case,
                        sealed,
                        proof,
                        request_id,
                    )
                    assert_uncommitted(
                        database, sealed, before, storage, source_objects, pending=True
                    )
                    private_equal(retirement_intent(database, sealed), intent)
                    private_equal(owner.open(case["id"]), descriptor(sealed))
                    assert scoped_rows(database, other) == before_other
                    progress_other(
                        worker, fixture, other_grant, "while-locator-unavailable"
                    )
                    before_other = scoped_rows(database, other)
                finally:
                    hidden.rename(bundle)
                assert bundle_hashes(bundle) == archived_bytes
            if stage == "retire-exit-after-commit":
                # Terminal SQL is committed, but source files are the remaining
                # live physical copy until cleanup. Refuse to reclaim them if the
                # registered artifact disappeared during the crash/restart.
                hidden = tmp_path / "unavailable-before-cleanup"
                bundle.rename(hidden)
                try:
                    refused(
                        "storage-unavailable",
                        owner.retire_case,
                        sealed,
                        proof,
                        request_id,
                    )
                    assert_purged(database, sealed, before)
                    assert_intent(database, sealed, proof, request_id, committed=True)
                    assert object_hashes(storage, sealed) == source_objects
                    assert scoped_rows(database, other) == before_other
                    progress_other(
                        worker,
                        fixture,
                        other_grant,
                        "while-cleanup-locator-unavailable",
                    )
                    before_other = scoped_rows(database, other)
                finally:
                    hidden.rename(bundle)
                assert bundle_hashes(bundle) == archived_bytes
            assert_terminal(owner, database, sealed, proof, request_id)
            assert_purged(database, sealed, before)
            assert not (storage.objects / sha256(scope_id(sealed).encode())).exists()
            assert scoped_rows(database, other) == before_other
            assert object_hashes(storage, other) == other_objects
            assert bundle_hashes(bundle) == archived_bytes
            progress_other(worker, fixture, other_grant, "after-cleanup")
