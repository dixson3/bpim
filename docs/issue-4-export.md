# Portable Casefile archive, format 1

> This document records the earlier provider. Use [the native archive guide](native-archive.md) for the current schema, commands and package formats.

The archive provider publishes two immutable profiles from the sealed Casefile cut. Inspection is a self-contained, distributable projection and can be checked without PostgreSQL, a service, credentials or a private key. Resumable is authenticated private material containing the entire source inventory. An integrity result authorizes isolated restore. Retirement additionally requires the independent restore proof defined by the restore and retirement work items.

## Installation and storage authority

Schema migration 3 adds `bpim_registry.archive_catalog`, its guarded registration and integrity routines, and the read-only `bpim_storage` role's access to registered source identities and blobs. The application role has no direct archive-catalog DML. `scripts/postgres start` provisions `bpim_migration`, `bpim_app`, `bpim_storage`, `bpim_import` and `bpim_verifier` in a disposable PostgreSQL 16 instance and runs `bpim-migrate` with migration credentials before printing the runtime DSN. For an existing deployment, the database administrator must provision `bpim_storage` before running migration 3 and the confined import/verifier roles before migration 4. Runtime services still receive the restricted `bpim_app` DSN, never migration, bootstrap, import, verifier or repair-operator credentials.

The service operator configures `BPIM_ARCHIVE_ROOT` (an owner-only 0700 local directory) and `BPIM_ARCHIVE_KEY_FILE` (an owner-only 0600 Fernet key file whose containing directory has mode 0700). Generate the key once, retain a protected backup, and reuse it on restart. For example, with those environment variables set to operator-selected local paths:

```sh
install -d -m 700 "$BPIM_ARCHIVE_ROOT" "$(dirname "$BPIM_ARCHIVE_KEY_FILE")"
umask 077
uv run python -c 'import os; from pathlib import Path; from cryptography.fernet import Fernet; p=Path(os.environ["BPIM_ARCHIVE_KEY_FILE"]); p.open("xb").write(Fernet.generate_key())'
```

The key is never passed as an argument or returned by an API. Private files and their enclosing directories are checked for regular-file/directory type, ownership and exact modes. `BPIM_ARCHIVE_ROOT` can be configured independently of the key to register evidence. Export and verification require the key. Authenticated case ownership confers the service's archive-control authority; the configured service process has storage privilege. Worker and gate-only human grants confer historical read access, but no archive-control authority. Outsiders receive the same missing-case response as unknown cases. A separate storage operator has filesystem access and uses `BPIM_STORAGE_DATABASE_URL` with `bpim_storage` for source repair. That role has no case or archive-catalog mutation privilege.

The root contains:

- `objects/<sha256(scope_id)>/<sha256(bytes)>` — immutable per-scope physical source bytes, files 0600, directories 0700. A shared digest in two scopes has two independent source paths.
- `bundles/<locator>/inspection/manifest.edn` and `blob-<digest>.bin` members — inspection directory 0755, regular files 0644, suitable for copying out and distributing without the sibling private directory. The root and bundle itself remain 0700 until an operator deliberately copies the inspection directory to a distribution location.
- `bundles/<locator>/private/resume.fernet` — private ciphertext in a separate 0700 directory, file 0600. No credentials or keys are contained in archive configuration material. Original arbitrary resource content, including intentionally embedded private strings, and acquisition acknowledgments are preserved inside the encrypted payload.
- `bundles/.stage-<locator>-*` — temporary 0700 publication directories. Abandoned staging for the exact locator is cleaned on retry under its case lock. A finalized bundle is never replaced by retry.
- `repair.log` — append-only storage-operator diagnostics containing hashed case identity, generation, cut, digest, length and repair outcome. This is outside PostgreSQL and the sealed cut.

At registration the service validates the bounded decoded member, durably installs the immutable external file and commits the case-local PostgreSQL digest, length and original bytes. Failed database transactions may leave an unreferenced physical object; only committed blob registrations authorize use. The database copy provides a relational exact-byte check. Seal, export and integrity verification must read and validate the physical source file and compare it to the registered bytes. They never silently fall back to the database copy. Storage repair requires an existing registered identity, validated data from an operator-supplied protected backup file, and the exact current generation and cut (omit cut until seal). Once sealed, repair cannot create a new reference or alter any database row, receipt, head, journal frame or C. During [conditional retirement](issue-4-retire.md) the provider retains source files until scoped database removal commits. It reopens the registered archive before reclaiming the per-scope object directory, then persists cleanup completion. Another scope's same-digest file and the independent archive bundle remain untouched.

Example repair, with a configured operator DSN/root and a 0600 backup in a 0700 directory:

```sh
bpim repair-blob CASE --scope-id SCOPE --generation 1 --cut C \
  --digest SHA256 --length N --backup /protected/backup.blob
```

Before seal omit `--cut`. A missing, damaged, unregistered or identity-mismatched source file fails the appropriate seal or export/integrity operation. An already good registered file is accepted idempotently. Command output contains identity, digest, length and a boolean repair result. The backup bytes and key never appear in output.

## Authenticated API and CLI

The existing workflow route supports keyed `close`, `seal`, `register-blob` and `tombstone` operations. The seal response contains `{id, scope_id, generation, cut, bounds, state, address}`. The Python client supplies `close_case(case, key, decision)` and `seal_case(case, key)` convenience methods.

All archive actions use `POST /bpim/v1/casefiles/{case_id}/archive/{operation}`. The body for `export` or `status` is `{"scope_id": "…", "generation": 1, "cut": 42}`. `verify` additionally requires `handle`, `inspection_digest`, and `private_digest` from the source export response. All caller-supplied parameters are bounded. The owner, state, generation and cut are checked under the source case lock. The server selects the only supported logical profile pair, `inspection+resumable`, and selects the locator. No HTTP path, key, DSN or physical evidence location is accepted from callers.

`export` publishes both profiles atomically and idempotently. `status` returns `sealed-unexported`, `exported`, `integrity-verified`, or `verified` following independent isolated restore proof for the exact identity, or `retired` after terminal source removal (with durable `cleanup_completed` state). Published responses provide the opaque locator and cut-bound handle, the inspection and resumable SHA-256 digests and byte lengths, and separate `integrity_verified` and `restore_verified` flags. The inspection digest is SHA-256 of canonical `manifest.edn` bytes, which contain the expected digest and length of every released attachment. The resumable digest is SHA-256 of the exact Fernet ciphertext. The locator/handle is SHA-256 of canonical JSON containing the format version, profile pair, case identity, scope identity, generation and C. A handle from another case or cut cannot authorize verification. No private arguments, results, proof hashes, tokens, archive plaintext or local storage paths appear in the HTTP response.

Python client methods are `export_archive(sealed)`, `archive_status(sealed)` and `verify_archive(sealed, catalog)`. The CLI supports:

```sh
bpim archive CASE export --scope-id SCOPE --generation 1 --cut C
bpim archive CASE status --scope-id SCOPE --generation 1 --cut C
bpim archive CASE verify --scope-id SCOPE --generation 1 --cut C \
  --handle HANDLE --inspection-digest PUBLIC_SHA256 --private-digest PRIVATE_SHA256
bpim inspect /copied/inspection --expected-digest PUBLIC_SHA256
```

Offline `inspect` verifies all declared files and prints the public manifest as JSON. The expected manifest digest should be obtained through a trusted channel. Inspection verification alone confers no authority to access private material, execute, restore or retire. The command requires no token, base URL, database URL or network and works with only the copied inspection directory. The integration test actually stops its disposable source PostgreSQL instance and source service before offline inspection.

## Inspection manifest and publication policy

The deterministic portable manifest uses UTF-8 EDN with a trailing newline. It accepts string-keyed maps, vectors, strings, finite numbers, booleans and `nil`; maps are lexically ordered, vector order is defined by the inventory, and tokens are separated by single spaces. The bounded, non-evaluating reader rejects duplicate keys, tags, comments, symbols, malformed and noncanonical representations and excessive nesting. Required keys are `version`, `profile`, `provider`, `source`, `identity`, `heads`, `revisions`, `frames`, and `blobs`. `source` identifies the inventory schema and pinned BDP baseline. `identity` includes case ID, scope ID, g and C. Resource IDs (including generated dependency IDs) and revision IDs are mapped to independent local `r/N` and `v/N` ordinals sorted over the exact durable inventory; neither revision ordinals nor lexical UUID order imply chronology. Step names are local to their definition projection. The original id/rev mapping is private. Every public pin, head key, relationship, edge, source-to-step mapping, and frame uses the same alias mapping. Full non-head revisions and tombstones are included.

The resource projection is type-specific. Known provider relationships include plan and formula pins, occurrences, attempt inputs/guidance and deadlines, proposal/decision/active state, outcomes and verdict, evidence pins, definitions and graph topology, shared compiled templates, invocations, two run mappings and dependency edges. Historical baseline frames mark unavailable history order and preserve the baseline head map. Subsequent effect and call frames preserve ordering and known typed pins without private arguments/results or acquisition proofs. Unknown or malformed structural links refuse the profile. Each projected revision contains its canonical original body digest and encoded size, the projected body, and typed digest/length attachment inventory. The exact SQL JSONB row text is separately retained in the private payload.

Arbitrary source text, labels, arbitrary body fields, bindings, proof material, and evidence strings remain private by default. A caller deliberately releases bounded inspection-safe data by placing an `inspection` object in a resource body or in completion evidence data:

```json
{
  "inspection": {
    "data": {"count": 3, "passed": true},
    "blobs": [{"$blob": {"digest": "<sha256>", "length": 4}}]
  }
}
```

The `data` value and listed bytes are mandatory for the inspection profile. They are checked for original resource ID/rev markers and secret values, including configured bearer secrets and recorded acquisition tokens, before projection. Unsafe explicitly released content refuses export. Unreleased typed attachment references are represented by their digest, length and aliased owners; their bytes exist only in the protected private package. Every listed public blob is named `blob-<sha256>.bin`, with its exact length/digest declared in the manifest. Caller-controlled names never become file or directory names. The service suppresses raw HTTP access-path logging because authorized resource paths may contain confidential caller-chosen IDs. The manifest includes all registered blobs, even those wholly withheld. Arbitrary strings that resemble URLs, paths, hashes or commits are opaque and are never dereferenced. Offline verification rejects undeclared or duplicate members, foreign pins, symlinks, nonregular files, invalid names, missing bytes, wrong lengths or digests, unsupported versions and size overruns.

## Resumable material and restore handoff

`src/bpim/private_archive.py` implements format 1 using maintained `cryptography.fernet.Fernet`. The canonical JSON plaintext is constructed and authenticated in memory, then ciphertext is staged in the private directory. It contains:

- `format` = `bpim/resumable`, `version` = 1, `identity` = exact case/scope/g/C and `inspection_digest` = the paired manifest digest.
- `aliases` maps every `r/N` to `{"id": original_id, "revisions": {"v/N": original_revision}}`.
- `tables` is a map of source table name to complete JSON-compatible source rows. `row_json` contains the corresponding exact PostgreSQL JSONB textual rows, sorted deterministically. For an exact relational import use the original JSONB row strings, preserving precision and unmodified opaque body data. Parsed tables facilitate reference validation.
- `blobs` maps digest to base64 of the original physical source bytes, including both public and withheld attachments.

`archive_inventory.TABLES` specifies all source relations and primary keys: `scope`, `casefile`, `scope_counter`, `resource`, `resource_revision`, `direct_revision`, `journal`, `lease`, `completion`, `worker`, `create_request`, `workflow_request`, `lifecycle_request`, `blob`. The blob rows in the package are metadata, with bytes in `blobs`. Lease facts are historical and must not become live leases on restore. `workflow_request` keeps original generation/principal/operation/key, normalized arguments and original result. `completion` keeps proof hash, submission and exact acknowledgment. The relational validator checks matching source ownership, primary keys, head and revision consistency, coherent journal cut, original claim and attempt links, proof-bound accepted completion rows and their keyed acknowledgments (including multiple keys per accepted attempt), and every registered or referenced byte. No archive-control decisions are in the inventory. The original address is retained as routing provenance; an isolated destination can generate its own address without following source endpoints.

Use `read_private_package(inspection_directory, private_file, key_file, expected_inspection_digest=..., expected_private_digest=..., expected_identity=...)` in a confined operator process. It checks private file and key permissions, decrypts and authenticates, verifies the inspection format and binding, validates the exact relational inventory, rebuilds the public projection and reverse map from private contents, and compares every public member. Its return value is private and must never become an HTTP or CLI response. `payload_blobs(payload)` decodes the verified byte inventory. `read_inventory(conn, case)` is the provider-side authoritative source comparison. `validate_inventory` and `encrypt_payload` are also available for controlled restore validation and adversarial fixtures. `tests/archive_fixture.py::populate_archive` supplies the reusable two-run, two-revision confidential input, gate approval, old pins, live and replaced grants, tombstone, public/withheld blobs and receipt fixture for restore. Its returned private values are test-memory only.

The format has a 4 MiB per-blob limit and a 64 MiB per-profile package ceiling. The sealed cut's `bounds` record is authoritative, derived from the fence's conservative inventory rule (`bpim_scopes.admit_archive`) before seal. The provider checks every encoded member and aggregate size using those admitted bounds, including canonical EDN, private JSON, Fernet envelope and actual ciphertext length. The reader enforces absolute format bounds and the original private seal bounds. An unsupported aggregate or unsafe required inspection projection retains the source rather than dropping history or receipts. Any error leaves the catalog unverified.

## Publication, integrity and recovery

The source Casefile remains locked through export, consistent inventory read and catalog write. Scope B requires a different lock and remains independently usable. Both profiles stage on the configured filesystem. Each member is written, fsynced and closed, each directory fsynced, and one atomic directory rename publishes the pair; its parent is fsynced before catalog registration. An interrupted pre-publication staging directory cannot be mistaken for a final locator. An interrupted publication or registration can leave a finalized unregistered directory. Retry reopens and authenticates the exact existing bytes against the source, then registers the original ciphertext digest rather than regenerating random encryption. Logical export is unique by case/g/C and profile pair. The source row lock and unique catalog key serialize concurrent exporters. Once registered, retries reopen and check the exact recorded digests. A corrupt previously finalized bundle fails explicitly and is never overwritten by export.

The independent `verify` action uses a new transaction, reopens finalized files, authenticates both profiles, checks the source physical bytes and the complete source inventory at the exact cut, and calls the restricted catalog verification routine only after all comparisons succeed. It records integrity success for the exact identity and digests. A restart or retry changes no scoped rows or frames. The catalog is outside the sealed cut and holds only immutable artifact identity, lengths/digests and provider verification progress. No partial directory or failed verification becomes a new successful record. The isolated import and independent verifier operating procedures are documented in [Isolated restore and original-authority replay](issue-4-restore.md). The verifier records a separate source `restore_verified` proof only after equality with a replay-only destination at g/C.

The test suite exercises registered external byte repair before and after seal, scoped DB equality across repair; independent case B action; concurrent exporters and validators; process restart and interrupted stage/publication/registration; dropped HTTP acknowledgment; private key and file/directory modes; source and manifest corruption; exact retry; cut-handle mismatch; aggregate and publication-safety refusal; and offline positive and malformed artifacts, including actual synthetic credentials and confidential caller IDs excluded from public files and CLI output.
