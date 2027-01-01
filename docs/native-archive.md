# Sealing and inspecting native cases

Use the [Casefile migration inventory](native-casefile.md#operator-field-mapping) to distinguish authenticated members from operator commands. [CF-Cut](specs/casefile-v1.md#cf-cut) and [CF-Generation](specs/casefile-v1.md#cf-generation) specify the receipt, address and pin checks across the move.

## Managed publication (A1–A6)

Install schema 12 under the installer lock. The installer checks the v11 predecessor SQL and the companion wire catalog before adding owner publication receipts. The v11 snapshots remain available for the migration check. The negotiated Casefile registry adds seven operations. Start with `client.casefile().await?` and open the case by ID. Mutations return a committed call with a call ID, transaction and typed value. Reuse the original key and exact arguments after a lost reply. The provider binds the case, address, generation, authenticated owner, operation, request metadata, expected heads and normalized arguments under the case lock. A changed intent conflicts. Each cut-addressed publication has a durable operational receipt outside the journal. This keeps the sealed sequence and both package digests fixed.

| Member | Public Rust call on the negotiated client | Owner observation |
| --- | --- | --- |
| tombstone | `tombstone(&case, key, &pin)` | The expected map must match the exact input head. Historical pins continue to resolve. |
| register-blob | `register_blob(&case, key, bytes)` | Canonical base64, SHA-256 and byte count. The receipt contains the reference. |
| close | `close_case(&case, key, decision)` | Drain existing acquisitions. New scheduling ends at this journal frame. |
| seal | `seal(&case, key)` | Freeze all revisions and registered members. Use the returned positive cut sequence. |
| export | `export(&case, key, cut)` | Publish both profiles together and return the pinned catalog result. |
| status | `archive_status(&case, cut)` | Read the sealed state or recheck the published profiles. |
| verify | `verify_archive(&case, key, cut)` | Independently reopen both profiles and obtain the native authority ticket when eligible. |

An unreleased or missing historical attachment can prevent sealing even after its input has a tombstone. Supply missing registered content through the storage operator. After publication, status, export and verification read the bytes again. Corruption blocks acknowledgment even for the original key. Work on an interrupted export uses the same sealed cut under the case lock. The catalog accepts the existing directory only after both profiles reopen and match the original inventory. Rebuilding a damaged published package requires operator reconciliation.

The [live evidence reader](../src/case_evidence.rs) verifies a portable signed view at a live cursor. The offline inspection directory contains filtered aliases, pins, links, authorized members and digests. The private resume reader authenticates encrypted history against trusted catalog pins and compares it to the same inspection manifest. Run inspection and repair locally with the commands below. The HTTP contract takes a logical case and positive sequence. Installation credentials, storage policy, package directories, operator permissions and key files stay with the operator.

Run `cargo test --locked --test decisions sealing:: -- --test-threads=3` to reproduce the [public lifecycle and inventory assertions](../tests/support/sealing.rs). The shared `sealing::terminal(&fixture, &root, held_route)` helper returns the independently observed public cut and verification response while the source is still live. Pass false for ordinary delivery or true for the interrupted human-authorized route. `published` accepts a prepared case, including the mounted retry and shared approval histories. The fixture compares receipt counts with journal operations and private inventory with the CLI-checked public manifest. Copy both directories together and keep the trusted entry and operator key outside the public artifact. The private history retains revision pins, submissions, outcomes, decision links, producer digests, observer grants, acquisition chronology and original receipts for offline admission.


The native provider supports two versioned profiles at a single sealed cut. A case owner can publish both in one transaction and can verify them later. The inspection directory is the only part meant for distribution. The encrypted resume record includes identity mappings and private workflow receipts, including the credentials needed to recover an outstanding claim.

## Install and protect the store

Follow [native installation](native-provider.md#install-in-a-dedicated-database). Run `bpim install` as the installer for a new database or a native v1 through v4 registry. The v3 installer verifies previous routine bodies, role grants and table layouts before upgrading. Cases with pre-journal history receive a checkpoint listing their existing revisions on the first v3 write. The package preserves the earlier receipts without assigning artificial event times to them.

Run the daemon and storage operator under the account that owns the local archive. Use a local filesystem supporting no-replace rename and directory fsync. Prepare a new, empty root and an independent, randomly generated key once. The following shell snippet assumes an existing protected parent and refuses to overwrite an existing key.


```sh
umask 077
mkdir -m 700 /srv/bpim/archive /srv/bpim/keys
( set -C && head -c 32 /dev/urandom > /srv/bpim/keys/archive.key )
export BPIM_ARCHIVE_ROOT=/srv/bpim/archive
export BPIM_ARCHIVE_KEY_FILE=/srv/bpim/keys/archive.key
bpimd
```

Use 0700 for the private directories and 0600 for the key and private files. Keep the 32 raw key bytes outside the published tree. Retain a separate protected backup of the key and registered bytes. Embedded hosts attach storage once with `Provider::enable_archive(archive::Storage::open(root, key_file)?)`. Separate service instances for the same database need the same protected store, key, origin and credential policy. Writes serialize on the owning case row. Verification holds that lock across inventory, physical checks and catalog comparison. Independent cases can progress while a case is waiting.

## Drain and seal

Use the same case, generation and operation key throughout a retry. Supply the scope UUID from the endpoint returned by `open`. The client passes the generation outside the operation arguments. The CLI reads a JSON object from stdin or `--data-file FILE`. Send an authenticated POST to `/bpim/v1/casefiles/{case_id}/workflow/{operation}` with `Idempotency-Key`. Include the positive `generation` alongside the listed fields in the JSON body.

| Operation | Owner arguments | Effect |
| --- | --- | --- |
| `tombstone` | `id` and `expected_head` containing the exact revision UUID | Retires an input identity. Earlier pinned versions remain readable. |
| `close` | `scope_id` and a nonblank `decision` of up to 1,000 characters | Ends dispatch and claims. Existing workers may still complete live attempts without proposing an amendment. |
| `register-blob` | `digest`, `length`, `base64` | Installs and syncs immutable bytes before recording the scope-local registration. |
| `seal` | `scope_id` | Revalidates the complete inventory at the last journal frame and returns its sequence as `cut`. |
| `export`, `status`, `verify` | `scope_id` and integer `cut` | Publish, read the current status, or independently verify both profiles. |

An input revision may contain a pending reference such as `{"$blob":{"digest":"<64 lowercase hex digits>","length":7}}`. Registration uses canonical padded standard base64 and SHA-256 of at most 4 MiB of decoded bytes. The wire limit is 6 MiB. `Session::register_blob` and `Client::register_blob` accept the bytes directly. `Blob::of(data).reference()` constructs a typed reference without registering anything.

During draining the owner can still write input revisions and register evidence. Seal checks all historical attachment references, including superseded revisions. Each reference must match a committed digest and length in the same scope, and the corresponding regular file must still match. Files left after SQL rollback confer no registration. If registration is pending, register the exact bytes and retry seal. Failure rolls back the transition, sequence, journal and receipt. Seal records the final journal digest, inventory commitment and package bounds. Each profile admits at most 64 MiB including its member bytes and private envelope. The application rechecks these bounds when publishing.

An exact close or seal retry returns the original acknowledgment. Changed arguments under the same key conflict. Sealed cases preserve authorized historical reads and reject workflow replay, including attempts to retrieve a private lease proof. Publication metadata and repair events live outside the cut.

## Publish and inspect

For example, with the authenticated CLI pointed at an existing case, use the following commands. Set `SCOPE_ID` to its scope UUID and set `CUT` to the integer returned by seal.

```sh
printf '%s\n' "{\"scope_id\":\"$SCOPE_ID\",\"decision\":\"review finished\"}" |
  bpim workflow "$CASE_ID" close --generation 1 --request-id close-1
printf '%s\n' "{\"scope_id\":\"$SCOPE_ID\"}" |
  bpim workflow "$CASE_ID" seal --generation 1 --request-id seal-1
printf '%s\n' "{\"scope_id\":\"$SCOPE_ID\",\"cut\":$CUT}" |
  bpim workflow "$CASE_ID" export --generation 1 --request-id publish-1
```

The owner receives an opaque handle and digest pins. The service derives the storage locator internally. Publication writes a private staging directory, syncs all members and directories, checks both profiles, then renames the pair before the database registers it. A retry cleans the matching abandoned stage or reopens a finalized pair after a lost acknowledgment. It authenticates and compares the original bytes against the database and registered storage on every call. A changed catalog entry, key, source or member fails verification. Keep an independent copy of the returned public digest.

The public package contains canonical UTF-8 JSON in `manifest.json` plus the exact set of declared binary members. Revision aliases, heads, links and frames retain the graph without disclosing original IDs. An owner releases specific input data through a body field such as `{"inspection":{"data":{"passed":true},"blobs":[]}}`. Evidence supports the same policy inside its data. Explicitly list typed references in `inspection.blobs` to release bytes. A policy is a disclosure decision. Review its contents before publication. The provider screens disclosed keys, values and bytes for authenticated tokens, lease material and confidential identifiers. Other resource bodies and unlisted blobs stay private.

Copy only the complete `inspection/` directory. Offline inspection needs a regular directory at 0755 with 0644 regular files owned by the inspecting account. It works with the original database and service stopped.

```sh
bpim inspect ./inspection --expected-digest "$PUBLIC_DIGEST"
```

`bpim::archive::inspect(path, expected_digest)` validates exactly the declared files and relationships. Omitting the expected SHA-256 checks internal consistency. A digest obtained independently from the owner also pins the exact release. The offline reader rejects duplicate or noncanonical encodings, dangling aliases, broken heads, unexpected members, symlinks, links to another inode name, and size or digest mismatches.

The restricted package uses ChaCha20-Poly1305 with a fresh nonce. Authentication covers the cut, handle and inspection digest. `bpim::archive::read_resume` takes a protected bundle directory, the key file and trusted catalog entry. It authenticates the envelope, checks the inventory commitment, rebuilds the aliases and public projection, and verifies every attachment. Restrict access to the resulting inventory to storage operations.

## Recover registered bytes

With the dedicated `bpim_storage` PostgreSQL login, set `BPIM_DATABASE_URL` to its protected connection string and use the original `BPIM_ARCHIVE_ROOT`. Keep the backup in a 0700 directory as a 0600, single-link regular file. The request is JSON containing `case_id` and `scope_id` UUIDs, integer `cut` and `blob` with the registered digest and length. Supply the current journal sequence before seal or the fixed final sequence afterwards.

```sh
bpim repair-blob --request request.json --backup /srv/bpim/backup/member.bin
```

The storage routine checks the role and locks the exact case, scope and cut. It rejects unknown registrations, unsafe files and different bytes. The repair journal records the attempt and a sanitized outcome independently of case history. Recover original bytes before repeating a failed integrity check. The operator cannot replace published credentials, change a reference, register missing evidence, or mint a new archive with this command.

Run `cargo test --locked --test archive` using the provider prerequisites. The suite uses PostgreSQL 16, physical fault injection, concurrent HTTP and embedded sessions, process restart, standalone inspection and authenticated offline inventory comparison.
