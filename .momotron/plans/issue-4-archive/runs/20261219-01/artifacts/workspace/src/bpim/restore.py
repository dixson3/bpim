"""Confined import into a replay-only provider and independent source proof."""

import json
from pathlib import Path
from urllib.parse import urlsplit

import psycopg
from psycopg.errors import ObjectNotInPrerequisiteState
from psycopg.rows import DictRow, dict_row
from psycopg.types.json import Jsonb

from bpim.archive import archive_locator, archive_row, catalog_response, verify_bundle
from bpim.archive_inventory import (
    TABLES,
    canonical_json,
    identity_for,
    read_inventory,
    validate_inventory,
)
from bpim.archive_storage import (
    ArchiveError,
    ArchiveStorage,
    directory,
    sha256,
    source_blobs,
)
from bpim.private_archive import payload_blobs, read_private_package


def operator_connection(dsn, role):
    conn = psycopg.Connection[DictRow].connect(dsn, row_factory=dict_row)
    try:
        current = conn.execute("SELECT current_user AS role").fetchone()
        if current is None or current["role"] != role:
            raise ArchiveError("restore-operator-required", 403)
    except BaseException:
        conn.close()
        raise
    return conn


def installation(conn):
    row = conn.execute(
        "SELECT id, restore_origin FROM bpim_registry.installation WHERE singleton"
    ).fetchone()
    if row is None:
        raise ArchiveError("destination-uninitialized")
    return row


def destination_id(dsn):
    with operator_connection(dsn, "bpim_import") as conn:
        return installation(conn)["id"]


def source_authorities(tables):
    """Derive the trusted names only, never account credentials."""
    humans = set()
    for row in tables["resource_revision"]:
        body = row["body"]
        if row["type"] == "bpim/policy":
            for gate in body["gates"].values():
                humans.update(gate["approvers"])
        elif row["type"] in ("bpim/proposal", "bpim/decision") and "gate" in body:
            humans.update(body["gate"]["approvers"])
    return {
        "owner": tables["casefile"][0]["owner"],
        "workers": sorted({row["principal"] for row in tables["worker"]}),
        "humans": sorted(humans),
    }


def trusted_authorities(expected, supplied):
    try:
        if (
            set(supplied) != {"owner", "workers", "humans"}
            or not isinstance(supplied["workers"], list)
            or not isinstance(supplied["humans"], list)
        ):
            raise ArchiveError("restore-authority-conflict")
        supplied = {
            "owner": supplied["owner"],
            "workers": sorted(supplied["workers"]),
            "humans": sorted(supplied["humans"]),
        }
    except (TypeError, KeyError, ValueError) as exc:
        raise ArchiveError("restore-authority-conflict") from exc
    if supplied != expected:
        raise ArchiveError("restore-authority-conflict")
    return supplied


def authority_configuration(authorities, principals, humans):
    names = {authorities["owner"], *authorities["workers"], *authorities["humans"]}
    if not names <= set(principals) or not set(authorities["humans"]) <= set(humans):
        raise ArchiveError("restore-authority-conflict")


def validate_runtime_configuration(store, principals, humans):
    with store.connect() as conn:
        state = installation(conn)
        if (
            state["restore_origin"] is not None
            and state["restore_origin"] != store.base_url
        ):
            raise RuntimeError("Restored provider origin does not match configuration")
        for row in conn.execute(
            "SELECT r.authorities FROM bpim_registry.restored_from r JOIN bpim_registry.casefile c ON c.id = r.case_id WHERE c.state = 'replay-only'"
        ):
            authority_configuration(row["authorities"], principals, humans)


def normalize_origin(value):
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (ValueError, TypeError) as exc:
        raise ArchiveError("destination-origin-conflict") from exc
    if (
        not isinstance(value, str)
        or len(value) > 2000
        or any(ord(char) < 32 for char in value)
        or parsed.scheme not in ("http", "https")
        or port == 0
        or not parsed.netloc
        or not parsed.hostname
        or parsed.path not in ("", "/")
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ArchiveError("destination-origin-conflict")
    return value.rstrip("/")


def inventory_json(raw):
    # Use the already checked exact SQL JSONB strings. Combining the bounded
    # records as a parameter, rather than parsing and reserializing them, keeps
    # every number and opaque JSONB body at its original precision.
    return (
        "{"
        + ",".join(
            json.dumps(name) + ":[" + ",".join(raw[name]) + "]"
            for name in sorted(TABLES)
        )
        + "}"
    )


def restore_archive(
    dsn,
    root,
    bundle,
    key_file,
    destination_id,
    destination_origin,
    identity,
    inspection_digest,
    private_digest,
    authorities,
    fail_stage=None,
):
    """Install an authenticated bundle in a single isolated database transaction."""
    destination_origin = normalize_origin(destination_origin)
    bundle = directory(Path(bundle))
    if {item.name for item in bundle.iterdir()} != {"inspection", "private"}:
        raise ArchiveError("bundle-members")
    if root is None or bundle.resolve().parent == (Path(root).resolve() / "bundles"):
        raise ArchiveError("destination-storage-conflict")
    if not inspection_digest or not private_digest or identity is None:
        raise ArchiveError("restore-identity-conflict")
    inspection = directory(bundle / "inspection", 0o755)
    private_directory = directory(bundle / "private")
    if {item.name for item in private_directory.iterdir()} != {"resume.fernet"}:
        raise ArchiveError("bundle-members")
    private = private_directory / "resume.fernet"
    payload = read_private_package(
        inspection,
        private,
        key_file,
        expected_identity=identity,
        expected_inspection_digest=inspection_digest,
        expected_private_digest=private_digest,
    )
    tables, raw = payload["tables"], payload["row_json"]
    authorities = trusted_authorities(source_authorities(tables), authorities)
    original = tables["casefile"][0]
    if original["address"].rsplit("/scopes/", 1)[0] == destination_origin:
        raise ArchiveError("destination-origin-conflict")
    blobs = payload_blobs(payload)
    with operator_connection(dsn, "bpim_import") as conn:
        if installation(conn)["id"] != destination_id:
            raise ArchiveError("destination-identity-conflict")
        try:
            row = conn.execute(
                """
                SELECT bpim_registry.import_archive(%s,%s,%s,%s,%s,%s,%s::jsonb,%s) AS acknowledgment
            """,
                (
                    destination_id,
                    destination_origin,
                    Jsonb(identity),
                    inspection_digest,
                    private_digest,
                    Jsonb(authorities),
                    inventory_json(raw),
                    Jsonb(payload["blobs"]),
                ),
            ).fetchone()
        except ObjectNotInPrerequisiteState as exc:
            raise ArchiveError("restore-conflict") from exc
        if row is None:
            raise ArchiveError("restore-conflict")
        result = row["acknowledgment"]
        storage = ArchiveStorage(root)
        # The SQL installation lock remains held until the context commits.
        # Uncommitted files have no reachable registered reference. If a process
        # dies here, the same exact immutable bytes can be reused on retry.
        for digest, data in blobs.items():
            if result["installed"]:
                storage.put_blob(identity["scope_id"], digest, data)
            elif storage.read_blob(identity["scope_id"], digest, len(data)) != data:
                raise ArchiveError("blob-mismatch")
        if fail_stage == "precommit":
            raise ArchiveError("temporarily-unavailable", 503)
        acknowledgment = result["result"]
    if fail_stage == "postcommit":
        raise ArchiveError("temporarily-unavailable", 503)
    return acknowledgment


def restore_status(store, principal, case_id, human=False):
    from bpim.workflow import lock_case

    with store.connect() as conn:
        case, _ = lock_case(conn, principal, case_id, human)
        if case["owner"] != principal:
            raise ArchiveError("owner-required", 403)
        row = conn.execute(
            "SELECT * FROM bpim_registry.restored_from WHERE case_id = %s", (case_id,)
        ).fetchone()
        if row is None:
            raise ArchiveError("resource-not-found", 404)
        return {
            "id": case_id,
            "scope_id": case["scope_id"],
            "address": case["address"],
            "generation": case["generation"],
            "state": case["state"],
            "destination_id": row["destination_id"],
            "source": {
                "case_id": case_id,
                "scope_id": row["scope_id"],
                "address": row["source_address"],
                "generation": row["generation"],
                "cut": row["cut"],
                "inspection_digest": row["inspection_digest"],
                "private_digest": row["private_digest"],
            },
        }


def restored_inventory(conn, case, provenance):
    """Reconstruct the original inventory from independently installed SQL rows."""
    tables, raw = read_inventory(conn, case)
    if tables["lease"]:
        raise ArchiveError("restore-live-lease")
    if conn.execute(
        "SELECT 1 FROM bpim_registry.activation_request WHERE case_id = %s",
        (case["id"],),
    ).fetchone():
        raise ArchiveError("restore-activated")
    imported_leases = conn.execute(
        """
        SELECT to_jsonb(t)::text AS row FROM bpim_scopes.historical_lease t WHERE scope_id = %s
    """,
        (case["scope_id"],),
    ).fetchall()
    raw["lease"] = sorted(row["row"] for row in imported_leases)
    tables["lease"] = [json.loads(row) for row in raw["lease"]]
    # Address and replay-only state are the two deliberate routing/authority
    # changes at install. Normalize only those fields for source comparison.
    original = conn.execute(
        """
        SELECT (to_jsonb(t) || jsonb_build_object('address', %s::text,'state','sealed'))::text AS row
        FROM bpim_registry.casefile t WHERE id = %s
    """,
        (provenance["source_address"], case["id"]),
    ).fetchone()
    if original is None:
        raise ArchiveError("restore-inventory")
    raw["casefile"] = [original["row"]]
    tables["casefile"] = [json.loads(original["row"])]
    return tables, raw


def verify_restored(
    source_dsn,
    dest_dsn,
    source_root,
    dest_root,
    key_file,
    destination_id,
    identity,
    inspection_digest,
    private_digest,
):
    """Independently compare the exact sealed archive and isolated installed rows.

    Only the verifier role can record this proof, after profile authentication,
    source physical byte checks and destination comparison all succeed.
    """
    if (
        source_root is None
        or dest_root is None
        or Path(source_root).resolve() == Path(dest_root).resolve()
    ):
        raise ArchiveError("destination-storage-conflict")
    with (
        operator_connection(source_dsn, "bpim_verifier") as source,
        operator_connection(dest_dsn, "bpim_verifier") as destination,
    ):
        source_installation = installation(source)
        destination_installation = installation(destination)
        if (
            destination_installation["id"] != destination_id
            or source_installation["id"] == destination_id
        ):
            raise ArchiveError("destination-identity-conflict")
        case = source.execute(
            "SELECT * FROM bpim_registry.lock_case(%s)", (identity["case_id"],)
        ).fetchone()
        if case is None or case["state"] != "sealed" or identity_for(case) != identity:
            raise ArchiveError("archive-identity-conflict")
        catalog = archive_row(source, identity)
        if (
            catalog is None
            or not catalog["integrity_verified"]
            or catalog["inspection_digest"] != inspection_digest
            or catalog["private_digest"] != private_digest
        ):
            raise ArchiveError("archive-integrity-required")
        locator = archive_locator(identity)
        if locator != catalog["locator"]:
            raise ArchiveError("archive-identity-conflict")
        tables, raw = read_inventory(source, case)
        storage = ArchiveStorage(source_root)
        blobs = source_blobs(source, case, storage)
        validate_inventory(identity, tables, raw, blobs)
        verify_bundle(storage, locator, key_file, identity, tables, raw, blobs, catalog)
        restored = destination.execute(
            "SELECT * FROM bpim_registry.lock_case(%s)", (identity["case_id"],)
        ).fetchone()
        provenance = destination.execute(
            "SELECT * FROM bpim_registry.restored_from WHERE case_id = %s",
            (identity["case_id"],),
        ).fetchone()
        if (
            restored is None
            or provenance is None
            or restored["state"] != "replay-only"
            or identity_for(restored) != identity
            or provenance["destination_id"] != destination_id
            or provenance["scope_id"] != identity["scope_id"]
            or provenance["generation"] != identity["generation"]
            or provenance["cut"] != identity["cut"]
            or provenance["inspection_digest"] != inspection_digest
            or provenance["private_digest"] != private_digest
            or provenance["source_address"] != case["address"]
            or provenance["destination_address"] != restored["address"]
            or not isinstance(destination_installation["restore_origin"], str)
            or restored["address"]
            != destination_installation["restore_origin"]
            + "/scopes/"
            + identity["scope_id"]
            + "/"
            or provenance["authorities"] != source_authorities(tables)
        ):
            raise ArchiveError("restore-identity-conflict")
        imported_tables, imported_raw = restored_inventory(
            destination, restored, provenance
        )
        imported_blobs = source_blobs(destination, restored, ArchiveStorage(dest_root))
        validate_inventory(identity, imported_tables, imported_raw, imported_blobs)
        if imported_tables != tables or imported_raw != raw or imported_blobs != blobs:
            raise ArchiveError("restore-inventory-mismatch")
        count = destination.execute(
            "SELECT count(*) AS total FROM bpim_registry.casefile"
        ).fetchone()
        if count is None or count["total"] != 1:
            raise ArchiveError("restore-destination-not-isolated")
        proof = sha256(
            canonical_json(
                {
                    "identity": identity,
                    "destination_id": destination_id,
                    "destination_address": restored["address"],
                    "inspection_digest": inspection_digest,
                    "private_digest": private_digest,
                    "inventory_digest": sha256(canonical_json(imported_raw)),
                }
            )
        )
        result = source.execute(
            """
            SELECT * FROM bpim_registry.record_restore_verification(%s,%s,%s,%s,%s,%s,%s,%s)
        """,
            (
                identity["case_id"],
                identity["scope_id"],
                identity["generation"],
                identity["cut"],
                inspection_digest,
                private_digest,
                destination_id,
                proof,
            ),
        ).fetchone()
        if result is None:
            raise ArchiveError("restore-verification-conflict")
        # The destination lock remains held until the source proof commits.
        source.commit()
        return catalog_response(identity, result)
