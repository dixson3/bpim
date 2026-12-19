"""Authenticated resumable package. Private plaintext is constructed in memory."""

import base64
import binascii
import json
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from bpim.archive_contract import FORMAT_VERSION, MAX_PACKAGE
from bpim.archive_inventory import canonical_json, seal_bounds, validate_inventory
from bpim.archive_storage import ArchiveError, directory, read_file, sha256


def load_cipher(key_file):
    if key_file is None:
        raise ArchiveError("archive-key-unconfigured", 503)
    key_file = Path(key_file)
    directory(key_file.parent)
    key = read_file(key_file, 128, 0o600)
    try:
        return Fernet(key.strip())
    except (TypeError, ValueError) as exc:
        raise ArchiveError("invalid-archive-key") from exc


def private_payload(identity, inspection_digest, tables, row_json, blobs, aliases):
    return {
        "format": "bpim/resumable",
        "version": FORMAT_VERSION,
        "identity": identity,
        "inspection_digest": inspection_digest,
        "aliases": aliases,
        "tables": tables,
        "row_json": row_json,
        "blobs": {
            digest: base64.b64encode(data).decode("ascii")
            for digest, data in sorted(blobs.items())
        },
    }


def encrypt_payload(payload, cipher, limit=MAX_PACKAGE):
    plaintext = canonical_json(payload)
    if len(plaintext) > min(limit, MAX_PACKAGE):
        raise ArchiveError("archive-size-limit")
    ciphertext = cipher.encrypt(plaintext)
    if len(ciphertext) > min(limit, MAX_PACKAGE):
        raise ArchiveError("archive-size-limit")
    return ciphertext


def decode_payload(ciphertext, cipher):
    if len(ciphertext) > MAX_PACKAGE:
        raise ArchiveError("archive-size-limit")
    try:
        plaintext = cipher.decrypt(ciphertext)
        payload = json.loads(plaintext)
        if canonical_json(payload) != plaintext:
            raise ArchiveError("invalid-private-package")
    except InvalidToken as exc:
        raise ArchiveError("private-authentication") from exc
    except (ValueError, TypeError, RecursionError, UnicodeError) as exc:
        raise ArchiveError("invalid-private-package") from exc
    if (
        not isinstance(payload, dict)
        or payload.get("format") != "bpim/resumable"
        or payload.get("version") != FORMAT_VERSION
    ):
        raise ArchiveError("unsupported-private-version")
    if set(payload) != {
        "format",
        "version",
        "identity",
        "inspection_digest",
        "aliases",
        "tables",
        "row_json",
        "blobs",
    }:
        raise ArchiveError("invalid-private-package")
    return payload


def payload_blobs(payload):
    try:
        return {
            digest: base64.b64decode(data, validate=True)
            for digest, data in payload["blobs"].items()
        }
    except (AttributeError, ValueError, TypeError, binascii.Error) as exc:
        raise ArchiveError("invalid-blob-inventory") from exc


def read_private_package(
    inspection_directory,
    private_file,
    key_file,
    *,
    expected_inspection_digest=None,
    expected_private_digest=None,
    expected_identity=None,
    forbidden=(),
):
    """Authenticate both profiles, their binding and the exact relational inventory.

    Returns private values to a confined operator/restore caller only. Never use
    this return value as an HTTP response or CLI diagnostic.
    """
    from bpim.inspection import (
        InspectionError,
        build_inspection,
        encode_manifest,
        verify_inspection,
    )

    private_file = Path(private_file)
    directory(private_file.parent)
    ciphertext = read_file(private_file, MAX_PACKAGE, 0o600)
    if (
        expected_private_digest is not None
        and sha256(ciphertext) != expected_private_digest
    ):
        raise ArchiveError("private-digest-mismatch")
    payload = decode_payload(ciphertext, load_cipher(key_file))
    try:
        identity = payload["identity"]
        if expected_identity is not None and identity != expected_identity:
            raise ArchiveError("archive-identity-conflict")
        if (
            expected_inspection_digest is not None
            and payload["inspection_digest"] != expected_inspection_digest
        ):
            raise ArchiveError("profile-binding")
        if (
            set(identity) != {"case_id", "scope_id", "generation", "cut"}
            or type(identity["generation"]) is not int
            or type(identity["cut"]) is not int
        ):
            raise ArchiveError("archive-identity-conflict")
        manifest = verify_inspection(
            Path(inspection_directory), payload["inspection_digest"]
        )
        blobs = payload_blobs(payload)
        validate_inventory(identity, payload["tables"], payload["row_json"], blobs)
        bounds = seal_bounds(payload["tables"])
        if len(ciphertext) > min(bounds["resumable"], MAX_PACKAGE):
            raise ArchiveError("archive-size-limit")
        expected_manifest, members, aliases = build_inspection(
            identity, payload["tables"], blobs, forbidden
        )
        if aliases != payload["aliases"] or manifest != expected_manifest:
            raise ArchiveError("profile-inventory-mismatch")
        encoded = encode_manifest(expected_manifest)
        if sha256(encoded) != payload["inspection_digest"] or len(encoded) + sum(
            map(len, members.values())
        ) > min(bounds["inspection"], MAX_PACKAGE):
            raise ArchiveError("profile-inventory-mismatch")
        for name, data in members.items():
            if read_file(Path(inspection_directory) / name, MAX_PACKAGE) != data:
                raise ArchiveError("profile-inventory-mismatch")
    except InspectionError as exc:
        raise ArchiveError(exc.code) from exc
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ArchiveError("invalid-private-package") from exc
    return payload
