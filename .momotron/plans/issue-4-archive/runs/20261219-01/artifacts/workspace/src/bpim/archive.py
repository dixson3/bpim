"""Sealed cut export, atomic publication, catalog and independent integrity check."""

import os
import shutil
import tempfile
from pathlib import Path

from bpim.archive_contract import FORMAT_VERSION, MAX_PACKAGE
from bpim.archive_inventory import (
    canonical_json,
    identity_for,
    read_inventory,
    seal_bounds,
    validate_inventory,
)
from bpim.archive_storage import (
    ArchiveError,
    ArchiveStorage,
    directory,
    durable_write,
    read_file,
    sha256,
    source_blobs,
    sync_directory,
)
from bpim.private_archive import (
    encrypt_payload,
    load_cipher,
    payload_blobs,
    private_payload,
    read_private_package,
)
from bpim.workflow import lock_case


def archive_locator(identity):
    return sha256(
        canonical_json(
            {"profile": "inspection+resumable", "version": FORMAT_VERSION, **identity}
        )
    )


def archive_row(conn, identity):
    return conn.execute(
        """
        SELECT * FROM bpim_registry.archive_catalog WHERE case_id = %s
        AND scope_id = %s AND generation = %s AND cut = %s
    """,
        (
            identity["case_id"],
            identity["scope_id"],
            identity["generation"],
            identity["cut"],
        ),
    ).fetchone()


def catalog_response(identity, row):
    if row is None:
        return {**identity, "status": "sealed-unexported", "version": FORMAT_VERSION}
    status = (
        "verified"
        if row["restore_verified"]
        else "integrity-verified"
        if row["integrity_verified"]
        else "exported"
    )
    return {
        **identity,
        "version": FORMAT_VERSION,
        "status": status,
        "locator": row["locator"],
        "handle": row["locator"],
        "inspection": {
            "digest": row["inspection_digest"],
            "size": row["inspection_size"],
        },
        "resumable": {"digest": row["private_digest"], "size": row["private_size"]},
        "integrity_verified": row["integrity_verified"],
        "restore_verified": row["restore_verified"],
    }


def bundle_paths(storage, locator):
    target = storage.bundle_path(locator)
    directory(target)
    if {path.name for path in target.iterdir()} != {"inspection", "private"}:
        raise ArchiveError("bundle-members")
    inspection = directory(target / "inspection", 0o755)
    private = directory(target / "private")
    if {path.name for path in private.iterdir()} != {"resume.fernet"}:
        raise ArchiveError("bundle-members")
    return inspection, private / "resume.fernet"


def verify_bundle(
    storage, locator, key_file, identity, tables, raw, blobs, row=None, forbidden=()
):
    """Re-open committed filesystem bytes, comparing every source row and blob."""
    inspection, private = bundle_paths(storage, locator)
    inspection_bytes = read_file(inspection / "manifest.edn", MAX_PACKAGE)
    private_bytes = read_file(private, MAX_PACKAGE, 0o600)
    public_digest, private_digest = sha256(inspection_bytes), sha256(private_bytes)
    payload = read_private_package(
        inspection,
        private,
        key_file,
        expected_identity=identity,
        expected_inspection_digest=row["inspection_digest"] if row else public_digest,
        expected_private_digest=row["private_digest"] if row else private_digest,
        forbidden=forbidden,
    )
    if (
        payload["tables"] != tables
        or payload["row_json"] != raw
        or payload_blobs(payload) != blobs
    ):
        raise ArchiveError("source-inventory-mismatch")
    inspection_size = sum(path.stat().st_size for path in inspection.iterdir())
    private_size = len(private_bytes)
    bounds = seal_bounds(tables)
    if inspection_size > min(MAX_PACKAGE, bounds["inspection"]) or private_size > min(
        MAX_PACKAGE, bounds["resumable"]
    ):
        raise ArchiveError("archive-size-limit")
    result = {
        "locator": locator,
        "inspection_digest": public_digest,
        "private_digest": private_digest,
        "inspection_size": inspection_size,
        "private_size": private_size,
    }
    if row and any(row[key] != value for key, value in result.items()):
        raise ArchiveError("catalog-mismatch")
    return result


class ArchiveProvider:
    def __init__(self, store, credentials, humans):
        self.store = store
        self.forbidden = tuple(credentials.values())
        self.humans = humans

    def interrupt(self, stage):
        if self.store.fail_request == f"archive-{stage}":
            raise ArchiveError("temporarily-unavailable", 503)

    def publish(self, storage, locator, identity, tables, raw, blobs):
        from bpim.inspection import InspectionError, build_inspection, encode_manifest

        bounds = seal_bounds(tables)
        try:
            manifest, members, aliases = build_inspection(
                identity, tables, blobs, self.forbidden
            )
            encoded = encode_manifest(manifest)
        except InspectionError as exc:
            raise ArchiveError(exc.code) from exc
        inspection_size = len(encoded) + sum(map(len, members.values()))
        if inspection_size > min(MAX_PACKAGE, bounds["inspection"]):
            raise ArchiveError("archive-size-limit")
        payload = private_payload(
            identity, sha256(encoded), tables, raw, blobs, aliases
        )
        ciphertext = encrypt_payload(
            payload, load_cipher(self.store.archive_key_file), bounds["resumable"]
        )
        target = storage.bundle_path(locator)
        # The case row lock serializes all publishers for this immutable cut.
        # A process killed before rename leaves only an inaccessible staging dir.
        stage = Path(tempfile.mkdtemp(prefix=f".stage-{locator}-", dir=storage.bundles))
        try:
            inspection, private = stage / "inspection", stage / "private"
            inspection.mkdir(mode=0o755)
            inspection.chmod(0o755)
            private.mkdir(mode=0o700)
            for name, data in members.items():
                if Path(name).name != name or name == "manifest.edn":
                    raise ArchiveError("invalid-member-name")
                durable_write(inspection / name, data, 0o644)
            durable_write(inspection / "manifest.edn", encoded, 0o644)
            durable_write(private / "resume.fernet", ciphertext)
            sync_directory(inspection)
            sync_directory(private)
            sync_directory(stage)
            self.interrupt("stage")
            os.rename(stage, target)
            sync_directory(storage.bundles)
            self.interrupt("publication")
        except OSError as exc:
            raise ArchiveError("storage-unavailable") from exc
        finally:
            if stage.exists():
                shutil.rmtree(stage)

    def action(self, principal, case_id, operation, args):
        with self.store.connect() as conn:
            if operation == "status":
                from bpim.retire import owner_case

                case = owner_case(conn, principal, case_id, principal in self.humans)
            else:
                case, _ = lock_case(conn, principal, case_id, principal in self.humans)
                if case["owner"] != principal:
                    raise ArchiveError("owner-required", 403)
            if case["generation"] != args["generation"]:
                raise ArchiveError("stale-generation")
            if case["scope_id"] != args["scope_id"]:
                raise ArchiveError("resource-not-found", 404)
            if case["cut"] != args["cut"] or (
                case["state"] != "sealed"
                and not (operation == "status" and case["state"] == "retired")
            ):
                raise ArchiveError("invalid-archive-cut")
            identity = identity_for(case)
            row = archive_row(conn, identity)
            if operation == "status":
                response = catalog_response(identity, row)
                if case["state"] == "retired":
                    retired = conn.execute(
                        "SELECT cleanup_completed, result IS NOT NULL AS terminal FROM bpim_registry.retirement_intent WHERE case_id = %s",
                        (case_id,),
                    ).fetchone()
                    if row is None or retired is None or not retired["terminal"]:
                        raise ArchiveError("catalog-conflict")
                    response.update(
                        status="retired",
                        state="retired",
                        cleanup_completed=retired["cleanup_completed"],
                    )
                return response
            locator = archive_locator(identity)
            if operation == "verify":
                if row is None:
                    raise ArchiveError("archive-not-exported")
                if (
                    args["handle"] != locator
                    or args["inspection_digest"] != row["inspection_digest"]
                    or args["private_digest"] != row["private_digest"]
                ):
                    raise ArchiveError("archive-identity-conflict")
            storage = ArchiveStorage(self.store.archive_root)
            tables, raw = read_inventory(conn, case)
            blobs = source_blobs(conn, case, storage)
            validate_inventory(identity, tables, raw, blobs)
            target = storage.bundle_path(locator)
            if operation == "export":
                # Under the same cut lock, remove abandoned staging directories
                # for this exact locator only. Final bundles are never replaced.
                for orphan in storage.bundles.glob(f".stage-{locator}-*"):
                    directory(orphan)
                    shutil.rmtree(orphan)
                sync_directory(storage.bundles)
            if operation == "export" and row is None and not target.exists():
                self.publish(storage, locator, identity, tables, raw, blobs)
            inventory = verify_bundle(
                storage,
                locator,
                self.store.archive_key_file,
                identity,
                tables,
                raw,
                blobs,
                row,
                self.forbidden,
            )
            if operation == "export":
                if row is None:
                    row = conn.execute(
                        """
                        SELECT * FROM bpim_registry.record_archive(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    """,
                        (
                            case_id,
                            case["scope_id"],
                            case["generation"],
                            case["cut"],
                            principal,
                            locator,
                            inventory["inspection_digest"],
                            inventory["private_digest"],
                            inventory["inspection_size"],
                            inventory["private_size"],
                        ),
                    ).fetchone()
                    self.interrupt("registration")
            else:
                row = conn.execute(
                    """
                    SELECT * FROM bpim_registry.verify_archive(%s,%s,%s,%s,%s,%s,%s)
                """,
                    (
                        case_id,
                        case["scope_id"],
                        case["generation"],
                        case["cut"],
                        principal,
                        inventory["inspection_digest"],
                        inventory["private_digest"],
                    ),
                ).fetchone()
            if row is None:
                raise ArchiveError("catalog-conflict")
            return catalog_response(identity, row)
