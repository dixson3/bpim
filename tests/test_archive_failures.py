"""Failure boundaries for archive publication and independent readers."""

import base64
import copy
import json
import os
import shutil
import socket
from pathlib import Path
from time import monotonic, sleep

import pytest
from cryptography.fernet import Fernet
from test_archive import key_config
from test_fence import cut_state
from test_integration import (  # noqa: F401
    TOKENS,
    cli,
    connect,
    database,
    origin,
    refused,
    scope_id,
    service,
)

from bpim.archive import archive_locator
from bpim.archive_contract import MAX_PACKAGE
from bpim.archive_storage import ArchiveError, ArchiveStorage, sha256
from bpim.client import Client
from bpim.inspection import InspectionError, encode_manifest, verify_inspection
from bpim.private_archive import encrypt_payload, load_cipher, read_private_package


def create_sealed(owner, base, name):
    case = owner.create(name, "Archive case")
    data = b"\x00\xa2\xff\x11"
    attachment = owner.workflow(
        case,
        "register-blob",
        "register",
        digest=sha256(data),
        length=len(data),
        base64=base64.b64encode(data).decode(),
    )
    owner.put_revision(
        case,
        "input",
        "input",
        "input",
        {"inspection": {"data": {"count": 3}, "blobs": [attachment]}},
    )
    closed = cli(
        base,
        "alice",
        "workflow",
        case["id"],
        "close",
        "--generation",
        "1",
        "--request-id",
        "close",
        data={"scope_id": scope_id(case), "decision": "finished"},
    )
    assert closed["state"] == "closed"
    return cli(
        base,
        "alice",
        "workflow",
        case["id"],
        "seal",
        "--generation",
        "1",
        "--request-id",
        "seal",
        data={"scope_id": scope_id(case)},
    )


def assert_reader_failure(directory, expected_digest=None, code=None, **kwargs):
    with pytest.raises(InspectionError) as failure:
        verify_inspection(directory, expected_digest, **kwargs)
    if code is not None:
        assert failure.value.code == code


def test_archive_interruption_and_readers(database, tmp_path, monkeypatch):  # noqa: F811
    key = key_config(tmp_path, monkeypatch)
    storage = ArchiveStorage(Path(os.environ["BPIM_ARCHIVE_ROOT"]))
    base = origin()
    with Client(base, TOKENS["alice"]) as owner:
        with service(database, base):
            sealed = create_sealed(owner, base, "stage")
            other = create_sealed(owner, base, "other")
            before = cut_state(database, sealed)
        identity = {
            "case_id": sealed["id"],
            "scope_id": sealed["scope_id"],
            "generation": sealed["generation"],
            "cut": sealed["cut"],
        }
        target = storage.bundle_path(archive_locator(identity))
        expected_public = expected_private = ""
        abandoned = storage.bundles / f".stage-{target.name}-abandoned"
        for stage in ("stage", "publication", "registration"):
            with service(database, base, fail_request=f"archive-{stage}"):
                refused(
                    "temporarily-unavailable", owner.export_archive, sealed, status=503
                )
                assert owner.archive_status(sealed)["status"] == "sealed-unexported"
                assert cut_state(database, sealed) == before
            if stage == "stage":
                assert not target.exists()
                abandoned.mkdir(mode=0o700)
                (abandoned / "partial").write_bytes(b"staged ciphertext placeholder")
            elif stage == "publication":
                assert not abandoned.exists()
                expected_public = sha256(
                    (target / "inspection" / "manifest.edn").read_bytes()
                )
                expected_private = sha256(
                    (target / "private" / "resume.fernet").read_bytes()
                )
            else:
                assert (
                    sha256((target / "inspection" / "manifest.edn").read_bytes())
                    == expected_public
                )
                assert (
                    sha256((target / "private" / "resume.fernet").read_bytes())
                    == expected_private
                )
        with service(database, base):
            # Disconnect after writing the export request. Observe the winning
            # catalog transaction on a separate SQL connection before retrying.
            body = json.dumps(
                {
                    "scope_id": sealed["scope_id"],
                    "generation": sealed["generation"],
                    "cut": sealed["cut"],
                }
            ).encode()
            port = int(base.rsplit(":", 1)[1])
            request = (
                f"POST /bpim/v1/casefiles/{sealed['id']}/archive/export HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {TOKENS['alice']}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
            ).encode() + body
            with socket.create_connection(("127.0.0.1", port), timeout=3) as wire:
                wire.sendall(request)
            deadline = monotonic() + 5
            while monotonic() < deadline:
                with connect(database) as conn:
                    row = conn.execute(
                        "SELECT inspection_digest, private_digest FROM bpim_registry.archive_catalog WHERE case_id = %s",
                        (sealed["id"],),
                    ).fetchone()
                if row is not None:
                    break
                sleep(0.03)
            else:
                pytest.fail("Archive catalog commit was not observed")
            assert row == {
                "inspection_digest": expected_public,
                "private_digest": expected_private,
            }
            record = owner.export_archive(sealed)
            assert record["inspection"]["digest"] == expected_public
            assert record["resumable"]["digest"] == expected_private
            assert not record["integrity_verified"]
            other_record = owner.export_archive(other)
            refused("archive-identity-conflict", owner.verify_archive, other, record)
            refused(
                "stale-generation", owner.export_archive, {**sealed, "generation": 2}
            )
            refused(
                "resource-not-found",
                owner.export_archive,
                {**sealed, "scope_id": other["scope_id"]},
                status=404,
            )
            inspection = target / "inspection"
            private = target / "private" / "resume.fernet"
            original_ciphertext = private.read_bytes()
            original_key = key.read_bytes()
            try:
                key.write_bytes(Fernet.generate_key())
                refused("private-authentication", owner.verify_archive, sealed, record)
                assert owner.archive_status(sealed) == record
                key.unlink()
                refused("missing-member", owner.verify_archive, sealed, record)
                assert owner.archive_status(sealed) == record
            finally:
                key.write_bytes(original_key)
                key.chmod(0o600)
            try:
                key.chmod(0o644)
                refused("storage-permissions", owner.verify_archive, sealed, record)
                key.chmod(0o600)
                key.parent.chmod(0o755)
                refused("storage-permissions", owner.verify_archive, sealed, record)
            finally:
                key.parent.chmod(0o700)
                key.chmod(0o600)
            try:
                private.chmod(0o644)
                refused("storage-permissions", owner.verify_archive, sealed, record)
                private.chmod(0o600)
                private.parent.chmod(0o755)
                refused("storage-permissions", owner.verify_archive, sealed, record)
            finally:
                private.parent.chmod(0o700)
                private.chmod(0o600)
            assert owner.archive_status(sealed) == record
            manifest_file = inspection / "manifest.edn"
            original_manifest = manifest_file.read_bytes()
            try:
                manifest_file.write_bytes(b"broken")
                refused("digest-mismatch", owner.verify_archive, sealed, record)
                assert owner.archive_status(sealed) == record
                refused("digest-mismatch", owner.export_archive, sealed)
                assert sha256(private.read_bytes()) == expected_private
            finally:
                manifest_file.write_bytes(original_manifest)
            verified = owner.verify_archive(sealed, record)
            assert verified["integrity_verified"]
            assert cut_state(database, sealed) == before
            from_cli = cli(
                base,
                "alice",
                "archive",
                sealed["id"],
                "status",
                "--scope-id",
                sealed["scope_id"],
                "--generation",
                str(sealed["generation"]),
                "--cut",
                str(sealed["cut"]),
            )
            assert from_cli == verified
        copied = tmp_path / "copied"
        shutil.copytree(inspection, copied)
        manifest = verify_inspection(copied, expected_public)
        manifest_file = copied / "manifest.edn"
        blob_member = next(
            path for path in copied.iterdir() if path.name != "manifest.edn"
        )
        blob_bytes = blob_member.read_bytes()
        assert_reader_failure(copied, "f" * 64, "digest-mismatch")
        assert_reader_failure(
            copied,
            expected_public,
            "archive-size-limit",
            max_size=len(original_manifest) - 1,
        )
        blob_member.unlink()
        assert_reader_failure(copied, expected_public, "missing-member")
        blob_member.write_bytes(blob_bytes + b"x")
        assert_reader_failure(copied, expected_public, "blob-mismatch")
        blob_member.write_bytes(b"x" * len(blob_bytes))
        assert_reader_failure(copied, expected_public, "blob-mismatch")
        blob_member.unlink()
        blob_member.mkdir()
        assert_reader_failure(copied, expected_public, "invalid-member")
        blob_member.rmdir()
        blob_member.symlink_to(inspection / blob_member.name)
        assert_reader_failure(copied, expected_public, "invalid-member")
        blob_member.unlink()
        blob_member.write_bytes(blob_bytes)
        extra = copied / "extra"
        extra.write_bytes(b"extra")
        assert_reader_failure(copied, expected_public, "invalid-member")
        extra.unlink()
        manifest_file.write_bytes(b'{"version" 1 "version" 1}\n')
        assert_reader_failure(copied, code="invalid-manifest")
        for mutate, code in (
            (lambda m: m.update(version=2), "unsupported-version"),
            (lambda m: m["revisions"].append(m["revisions"][0]), "invalid-manifest"),
            (
                lambda m: m["heads"].update({next(iter(m["heads"])): "v/999"}),
                "invalid-manifest",
            ),
            (lambda m: m["blobs"][0].update(member="../forbidden.bin"), "missing-blob"),
            (lambda m: m["blobs"][0].update(length=MAX_PACKAGE), "invalid-blob"),
        ):
            changed = copy.deepcopy(manifest)
            mutate(changed)
            encoded = encode_manifest(changed)
            manifest_file.write_bytes(encoded)
            assert_reader_failure(copied, sha256(encoded), code)
        manifest_file.write_bytes(original_manifest)
        assert verify_inspection(copied, expected_public) == manifest
        payload = read_private_package(
            copied,
            private,
            key,
            expected_inspection_digest=expected_public,
            expected_private_digest=expected_private,
        )
        other_inspection = storage.bundle_path(other_record["locator"]) / "inspection"
        with pytest.raises(ArchiveError):
            read_private_package(other_inspection, private, key)
        private_stage = tmp_path / "private-stage"
        private_stage.mkdir(mode=0o700)
        altered_private = private_stage / "resume.fernet"
        for mutate, code in (
            (lambda p: p.update(version=2), "unsupported-private-version"),
            (lambda p: p.update(blobs={}), "blob-inventory"),
            (lambda p: p.update(inspection_digest="0" * 64), "digest-mismatch"),
        ):
            changed = copy.deepcopy(payload)
            mutate(changed)
            altered_private.write_bytes(encrypt_payload(changed, load_cipher(key)))
            altered_private.chmod(0o600)
            with pytest.raises(ArchiveError) as failure:
                read_private_package(copied, altered_private, key)
            assert failure.value.code == code
        altered_private.write_bytes(original_ciphertext[:-1] + b"?")
        with pytest.raises(ArchiveError) as failure:
            read_private_package(copied, altered_private, key)
        assert failure.value.code == "private-authentication"
        assert sha256(private.read_bytes()) == expected_private
        assert sha256((inspection / "manifest.edn").read_bytes()) == expected_public


def test_archive_admission_and_unsafe_release(database, tmp_path, monkeypatch):  # noqa: F811
    key_config(tmp_path, monkeypatch)
    root = Path(os.environ["BPIM_ARCHIVE_ROOT"])
    storage = ArchiveStorage(root)
    base = origin()
    with service(database, base), Client(base, TOKENS["alice"]) as owner:
        excessive = owner.create("aggregate", "Aggregate admission")
        for index in range(4):
            owner.put_revision(
                excessive,
                f"large-{index}",
                f"large-{index}",
                "input",
                {"value": "x" * 100_000},
            )
        closed = owner.close_case(excessive, "close", "draining")
        before = cut_state(database, excessive)
        refused("archive-size-limit", owner.seal_case, closed, "seal")
        assert cut_state(database, excessive) == before
        with connect(database) as conn:
            assert (
                conn.execute(
                    "SELECT 1 FROM bpim_registry.archive_catalog WHERE case_id = %s",
                    (excessive["id"],),
                ).fetchone()
                is None
            )
        assert not list(storage.bundles.iterdir())

        case = owner.create("unsafe", "Unsafe public attachment")
        hidden = "confidential-label-must-be-aliased"
        data = hidden.encode() + b"\x00" + TOKENS["alice"].encode()
        attachment = owner.workflow(
            case,
            "register-blob",
            "register",
            digest=sha256(data),
            length=len(data),
            base64=base64.b64encode(data).decode(),
        )
        owner.put_revision(
            case,
            "input",
            hidden,
            "input",
            {"inspection": {"data": {}, "blobs": [attachment]}},
        )
        sealed = owner.seal_case(owner.close_case(case, "close", "ready"), "seal")
        before = cut_state(database, case)
        refused("unsafe-inspection", owner.export_archive, sealed)
        assert owner.archive_status(sealed)["status"] == "sealed-unexported"
        assert cut_state(database, case) == before
        assert not list(storage.bundles.iterdir())
