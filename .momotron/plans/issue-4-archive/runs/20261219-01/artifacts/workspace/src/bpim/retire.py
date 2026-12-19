"""Owner-authorized retirement of one independently verified sealed cut."""

import os
import shutil

from psycopg.errors import ObjectNotInPrerequisiteState, QueryCanceled
from psycopg.types.json import Jsonb

from bpim.archive import archive_locator, archive_row, bundle_paths, verify_bundle
from bpim.archive_contract import MAX_PACKAGE
from bpim.archive_inventory import identity_for, read_inventory, validate_inventory
from bpim.archive_storage import (
    ArchiveError,
    ArchiveStorage,
    directory,
    read_file,
    sha256,
    source_blobs,
    sync_directory,
)
from bpim.private_archive import read_private_package
from bpim.workflow import gate_access


def owner_case(conn, principal, case_id, human=False):
    """Lock the authoritative identity, including a terminal owner descriptor."""
    case = conn.execute(
        "SELECT * FROM bpim_registry.lock_case(%s)", (case_id,)
    ).fetchone()
    if case is None:
        raise ArchiveError("resource-not-found", 404)
    if case["owner"] == principal:
        return case
    if case["state"] != "retired":
        member = conn.execute(
            "SELECT 1 FROM bpim_registry.worker WHERE case_id = %s AND principal = %s",
            (case_id, principal),
        ).fetchone()
        if member or (human and gate_access(conn, case["scope_id"], principal)):
            raise ArchiveError("owner-required", 403)
    raise ArchiveError("resource-not-found", 404)


def intent_row(conn, case_id, args, key, principal):
    row = conn.execute(
        """
        SELECT *, arguments = %s AS matches FROM bpim_registry.retirement_intent WHERE case_id = %s
    """,
        (Jsonb(args), case_id),
    ).fetchone()
    if row is not None and (
        row["principal"] != principal or row["request_id"] != key or not row["matches"]
    ):
        raise ArchiveError("request-conflict")
    return row


def verified_catalog(conn, case, args):
    if args["generation"] != case["generation"]:
        raise ArchiveError("stale-generation")
    if args["scope_id"] != case["scope_id"]:
        raise ArchiveError("resource-not-found", 404)
    if case["state"] not in ("sealed", "retired") or args["cut"] != case["cut"]:
        raise ArchiveError("invalid-archive-cut")
    identity = identity_for(case)
    catalog = archive_row(conn, identity)
    if (
        catalog is None
        or not catalog["integrity_verified"]
        or not catalog["restore_verified"]
    ):
        raise ArchiveError("archive-verification-required")
    proof = conn.execute(
        """
        SELECT 1 FROM bpim_registry.restore_verification WHERE case_id = %s AND scope_id = %s
        AND generation = %s AND cut = %s AND inspection_digest = %s AND private_digest = %s
    """,
        (
            case["id"],
            case["scope_id"],
            case["generation"],
            case["cut"],
            catalog["inspection_digest"],
            catalog["private_digest"],
        ),
    ).fetchone()
    if proof is None:
        raise ArchiveError("archive-verification-required")
    locator = archive_locator(identity)
    if (
        catalog["locator"] != locator
        or args["locator"] != locator
        or args["handle"] != locator
        or args["inspection_digest"] != catalog["inspection_digest"]
        or args["private_digest"] != catalog["private_digest"]
    ):
        raise ArchiveError("archive-identity-conflict")
    return identity, catalog


def reclaim_objects(storage, scope_id):
    """Only a committed terminal scope's independent source copy is reclaimed."""
    path = storage.objects / sha256(scope_id.encode())
    try:
        path.lstat()
    except FileNotFoundError:
        return
    directory(path)
    try:
        shutil.rmtree(path)
        sync_directory(storage.objects)
    except OSError as exc:
        raise ArchiveError("storage-unavailable", 503) from exc


class RetirementProvider:
    def __init__(self, store, credentials, humans):
        self.store = store
        self.forbidden = tuple(credentials.values())
        self.humans = humans

    def interrupt(self, stage):
        if self.store.fail_request == f"retire-exit-{stage}" and stage in (
            "after-intent",
            "after-commit",
            "after-cleanup",
        ):
            # Explicit test-only process interruption after a durable commit.
            os._exit(75)
        if self.store.fail_request == f"retire-{stage}":
            raise ArchiveError("temporarily-unavailable", 503)

    def check_live_archive(self, conn, case, identity, catalog):
        storage = ArchiveStorage(self.store.archive_root)
        tables, raw = read_inventory(conn, case)
        blobs = source_blobs(conn, case, storage)
        validate_inventory(identity, tables, raw, blobs)
        verify_bundle(
            storage,
            catalog["locator"],
            self.store.archive_key_file,
            identity,
            tables,
            raw,
            blobs,
            catalog,
            self.forbidden,
        )

    def verify_terminal_archive(self, storage, identity, catalog):
        # After purge no live inventory remains. Authenticate the immutable
        # registered pair against its previously independently verified digests.
        inspection, private = bundle_paths(storage, catalog["locator"])
        read_private_package(
            inspection,
            private,
            self.store.archive_key_file,
            expected_identity=identity,
            expected_inspection_digest=catalog["inspection_digest"],
            expected_private_digest=catalog["private_digest"],
            forbidden=self.forbidden,
        )
        if (
            sum(path.stat().st_size for path in inspection.iterdir())
            != catalog["inspection_size"]
            or len(read_file(private, MAX_PACKAGE, 0o600)) != catalog["private_size"]
        ):
            raise ArchiveError("catalog-mismatch")

    def establish_intent(self, principal, case_id, key, args):
        with self.store.connect() as conn:
            case = owner_case(conn, principal, case_id, principal in self.humans)
            intent = intent_row(conn, case_id, args, key, principal)
            identity, catalog = verified_catalog(conn, case, args)
            if intent is not None:
                # An existing exact intent is durable. The purge/cleanup phase
                # will re-open and check the registered immutable pair again.
                return
            if case["state"] != "sealed":
                raise ArchiveError("invalid-archive-cut")
            self.interrupt("before-verification")
            self.check_live_archive(conn, case, identity, catalog)
            self.interrupt("before-intent")
            row = conn.execute(
                """
                SELECT * FROM bpim_registry.begin_retirement(%s,%s,%s,%s,%s,%s,%s)
            """,
                (
                    case_id,
                    case["scope_id"],
                    case["generation"],
                    case["cut"],
                    principal,
                    key,
                    Jsonb(args),
                ),
            ).fetchone()
            if row is None:
                raise ArchiveError("request-conflict")
        self.interrupt("after-intent")

    def purge(self, principal, case_id, key, args):
        with self.store.connect() as conn:
            case = owner_case(conn, principal, case_id, principal in self.humans)
            intent = intent_row(conn, case_id, args, key, principal)
            if intent is None:
                raise ArchiveError("retirement-intent-required")
            identity, catalog = verified_catalog(conn, case, args)
            if intent["result"] is not None:
                return
            # A durable intent is not permission to delete without a fresh
            # successful read of the specific verified artifact and live cut.
            self.check_live_archive(conn, case, identity, catalog)
            try:
                result = conn.execute(
                    """
                    SELECT bpim_registry.purge_retirement(%s,%s,%s,%s,%s,%s,%s,%s) AS result
                """,
                    (
                        case_id,
                        identity["scope_id"],
                        identity["generation"],
                        identity["cut"],
                        principal,
                        key,
                        Jsonb(args),
                        self.store.fail_request == "retire-mid-purge",
                    ),
                ).fetchone()
            except QueryCanceled as exc:
                raise ArchiveError("temporarily-unavailable", 503) from exc
            except ObjectNotInPrerequisiteState as exc:
                raise ArchiveError("retirement-conflict") from exc
            if result is None:
                raise ArchiveError("retirement-conflict")
            self.interrupt("before-commit")
        self.interrupt("after-commit")

    def cleanup(self, principal, case_id, key, args):
        with self.store.connect() as conn:
            case = owner_case(conn, principal, case_id, principal in self.humans)
            intent = intent_row(conn, case_id, args, key, principal)
            identity, catalog = verified_catalog(conn, case, args)
            if intent is None or case["state"] != "retired" or intent["result"] is None:
                raise ArchiveError("retirement-conflict")
            if intent["cleanup_completed"]:
                return intent["result"]
            # Database purge is already committed. Retain any remaining source
            # files if the archive became unavailable since that commit.
            storage = ArchiveStorage(self.store.archive_root)
            self.verify_terminal_archive(storage, identity, catalog)
            reclaim_objects(storage, case["scope_id"])
            row = conn.execute(
                "SELECT bpim_registry.finish_retirement_cleanup(%s,%s,%s,%s) AS result",
                (case_id, principal, key, Jsonb(args)),
            ).fetchone()
            if row is None:
                raise ArchiveError("retirement-conflict")
            result = row["result"]
        self.interrupt("after-cleanup")
        return result

    def retire(self, principal, case_id, key, args):
        self.establish_intent(principal, case_id, key, args)
        self.purge(principal, case_id, key, args)
        return self.cleanup(principal, case_id, key, args)
