# Casefile 1.0.0 migration inventory

This inventory follows the native HTTP router and CLI, the closed workflow command set, the archive and restore implementations, and issue 7. The installed profiles cover the registry, reads and [managed case guards](native-guards.md). The catalog, individual operation bodies and reflection response enumerate the installation. Planned rows document migration inputs and carry no dispatch authority.

## Discovery and dispatch

Start at the configured origin plus `/casefile/` even on an empty installation. A service or data signpost returns `Link: </casefile/>; rel="urn:bpim:casefile"; type="application/json"`. Resolve only this local path against the configured origin. `links.serviceMeta` points to `sys/capabilities`. Core 0.2.3 and its pinned revision govern the envelope. Version 1.0.0 of `bpim.casefile` governs the package. Its URI authority is `https://bpim.dev/packages/bpim.casefile` at revision `1.0.0`. The URI identifies the package and is never dereferenced.

The capability response advertises the fixed `service-desc` link. GET `sys/packages/bpim.casefile/catalog` relative to the service. GET each `members[].id` in this same scope. The quoted ETag and `id.rev` identify the SHA-256 of the compact JSON body serialized by the provider with ordered object keys. Supply `If-None-Match` for a 304. The service does not allocate a case on discovery. The typed client pins the complete installation, checks the configured origin, link, Core profile, package authority, signatures, examples, ids, revisions and validators, then rechecks before provision. Any representation drift requires a compatible client build. Authenticated requests never follow redirects or switch to native routes. `Client::casefile()` returns the negotiated handle. Its `catalog()` gives the checked contract and `reflect()` gives operation bodies.

POST `{member.id}/-/call` with `Content-Type: application/json`, `Accept: application/json`, and a Core Request. `arguments` is a closed object. `idempotencyKey` is 1–200 ASCII letters, digits, underscores or hyphens. Bearer authentication establishes the principal. `calledBy`, `causedBy`, `metadata` and `provenance` use the ordinary Core envelope rules and convey no authority. `bdp-cause` and `bdp-call-id` correlate replies. Success uses HTTP 200 and `outcome.value`. A declared HTTP 409 failure uses `outcome.error`, package kind, code and retry instruction. A Core problem uses `application/problem+json` outside the reply. Correct malformed JSON, duplicate fields, invalid parameters and media negotiation before retrying. Authenticate on 401. Treat 404 as opaque. After a transport failure or 503 reuse the original provision key and title. A conflicting title requires a new intent. Never treat absence or refusal as permission to invoke a native route.

## Installed operations

In the table `C` is `/bpim/v1/casefiles`, `I` is `C/{case_id}`, and `S` is the returned `/scopes/{uuid}/` address. IDs, revisions and generations have separate domains. The immutable case UUID selects the installation. Its address identifies the actual data scope at the configured origin. Its positive integer generation fences installation changes. Resource pins use resource-relative IDs and exact UUID revisions. Omit an optional revision for the head. Never replace a missing historical revision with the head. The service authenticates before opening a case and applies native visibility and worker policy.

| Native route or operator | Member | Mapping and outcome |
| --- | --- | --- |
| Package inspection | reflect | Empty arguments return the installed operation bodies in registry order. |
| POST C, `create` | provision | `Idempotency-Key` becomes `idempotencyKey`, `title` stays in arguments. Principal and key select one receipt. Identical title reopens the case. A changed title gives `request-conflict`. |
| GET C, `list` | list | Empty arguments return visible cases ordered by UUID. |
| GET I, `open` | open | Path UUID becomes `id`. Returns `id`, `address`, `generation`, `state`. |
| GET `/bpim/v1/candidates`, `candidates` | candidates | Returns assigned cases with actionable work and their ready pins. |
| GET I/ready, `ready` | ready | Pass the opened `case`. Returns `case` and `ready` pins for this worker. |
| POST I/resolve-pin, `show --scope --revision` | resolve-pin | Pass `case` and `reference` with `scope`, `id`, `rev`. Exact local address and revision required. Reply binds `case` to `resource`. |
| GET S/{id} with optional `revision`, `show` | show | Pass `case` and `reference.id` with optional `scope` and `rev`. Native `ETag` identifies `resource.id.rev`. The reply includes the selected case and the full resource with `id`, `type`, `body`. |
| POST `/bpim/v1/scopes`, `create-scope` | Outside Casefile | Principal-scoped ordinary allocation takes `key` and `policy`. Ordinary package storage, calls, enumeration and mutation belong to that scope. |

## Field and refusal mapping

The configured origin and static bearer credentials identify the same installation and actor for both APIs. Send the credential in a single Authorization header. HTTP Link, ETag, If-None-Match, Accept, Content-Type and the Core revision travel as headers. Native allocation uses Idempotency-Key. The package uses the closed request field instead. Header context includes `bdp-cause`, `bdp-metadata` and `bdp-provenance`. Body context uses causedBy, calledBy, metadata and provenance. Repetition across competing sources fails. Context has a 16 KiB limit. A resource key is relative to one data scope. Each declared operation lives at its package path and carries its own revision. The registry never accepts operation URLs in arguments.

| Native result | Casefile handling | Caller action |
| --- | --- | --- |
| 400 malformed-request or invalid-parameter | Core Problem before invocation | Correct arguments, reference or context. |
| 400 invalid-definition | Native profile only | Check field and cause against the negotiated grammar. |
| 401 unauthenticated | Core Problem with Bearer challenge | Supply a valid credential. |
| 403 role refusal | Core forbidden | Use an authorized identity. |
| 404 missing or invisible | Core resource-not-found | Inspect only visible IDs. |
| 406 not acceptable | Core negotiation | Request JSON. |
| 409 request-conflict | Declared Casefile failure | Recover the original intent with its original key and title. |
| 409 stale-generation | Declared Casefile failure | Reopen and check the returned address and generation. |
| 503 temporarily unavailable | Core retry guidance | Preserve the key on retry. |
| Client installation refusal | Local negotiation error | Check Core revision, package version, profile requirements and the complete member set before calling. |

## Owner adoption and guarded workflow

The guards profile adds guard-state, history, enroll, grant-worker, put-revision, create-occurrence and add-dependency. The corresponding native workflow rows below supply the operation fields in `input`. Managed writes add `expected` and the exact case binding described in [the cutover and replay guide](native-guards.md). New Casefile allocations enroll before their address is returned. Older principal and key replays preserve their mode.

## Native workflow inventory and pending profiles

`workflow` posts to `I/workflow/{operation}` with bearer, `Idempotency-Key`, installation `generation` and the operation fields below. The key identifies an intent within actor and case history. Preserve it on ambiguous completion. Keep generation separate from each plan base, occurrence revision, attempt ID, proof, archive cut and restore evidence. The native HTTP 400 validation details, 403 role denials, hidden 404, 409 conflict or guard and 503 retry semantics remain native until the corresponding case call is installed. A typed validation error includes `field` and `cause`. The table records native inputs. Only installed members in the negotiated catalog accept managed requests.

| Native route or workflow name | Inputs in addition to the case | Operator or intended profile |
| --- | --- | --- |
| grant-worker | worker | owner assignment |
| put-revision | id, kind, body | case history writer |
| create-occurrence | id, plan, inputs, guidance | exact typed references |
| add-dependency | dependent, prerequisite | occurrence pins |
| claim | occurrence, duration_seconds | worker acquisition |
| heartbeat | occurrence_id, attempt_id, token, duration_seconds | current lease |
| release | occurrence_id, attempt_id, token | current lease |
| complete | occurrence_id, attempt_id, token, submission | current lease and policy |
| configure-policy | gates, plan_gate, legacy_base | policy owner |
| propose-plan | base, plan | plan revision |
| decide-plan | base, proposal, decision | designated human |
| GET I/definitions/profile | case ID | `definition-profile` identifies the native grammar |
| POST I/definitions/validate | generation, name, source_id, format, source | `validate-definition`, no publication |
| publish-definition | name, source_id, format, source | negotiated definition grammar |
| invoke-definition | definition, plan, target, bindings | pinned process or step |
| tombstone | id, expected_head | current head guard |
| register-blob | base64, digest, length | storage required, up to 4 MiB decoded |
| close | scope_id, decision | lifecycle decision |
| seal | scope_id | fixed history boundary |
| export, status, verify | scope_id, cut | storage profile, use the same sequence for all three |
| restore-status | scope_id | destination evidence |
| activate | scope_id, cut, private_digest | destination generation transition |
| retire | scope_id, cut, handle, locator, inspection_digest, private_digest | exact verified archive |

Native `workflow-definitions/1` and a future portable profile have independent compatibility checks. Later plan stages cover lease transfer, submissions, policy evidence, plan and decision history, process inspection, activation, replay and lifecycle audit. The archive entry keeps handle, locator, cut, public and private digests and byte counts. The cut includes seq, digest, public_bound, private_bound and source_digest. Local `bootstrap`, `install`, `installation-id`, `import-case`, `verify-restore`, `inspect` and `repair-blob` own database configuration, package directories, destination identity, import request, keys, proofs and repair media. Operator paths and secrets stay local.

Native generation accompanies every workflow payload. Export, status and verify take the operation name as their native key. Ordinary allocation keys, principal-scoped provisioning keys, case command keys, lease tokens and restore receipts occupy distinct domains. Keep the original command, generation, principal and key together on retries. An occurrence revision selects the work, an attempt ID names a lease and the token proves possession. A state transition does not rewrite a historical resource revision. The native definition profile supplies profile, formats, targets, scope and operations. Publishing and invoking check that profile first. The storage profile covers the cut, blob and restore rows. The registry and reads profiles can operate before storage is attached.

## Execution ownership

The [ownership protocol](native-ownership.md) adds authorize-run, revoke-run, claim, heartbeat, release, handoff, redeem, cancel-handoff, expire and the read-only submission-context check. The owner names the worker and submitter. Claim pins the run and observed heads in addition to the exact native ready reference. Proof-bearing commands pin the attempt and occurrence. Handoff replaces the active lease with a named reservation and requires redemption for a fresh proof. Native submission authority remains limited to the original lease holder.

## Operator field mapping

| Command | Native inputs and identity | Output and authority |
| --- | --- | --- |
| bootstrap, install | Administrator setup followed by installer credentials and migrations | Database roles and application schema |
| installation-id | Import login and isolated destination | Installation UUID |
| import-case | Local package, request, key file and destination root | Restore receipt containing case_id, scope_id, installation, generation, cut and private_digest |
| verify-restore | Separate verifier connections, source root, key file, destination root and import request | Cross-installation restore evidence |
| inspect | Directory and optional expected_digest | Local inspection and digest comparison |
| repair-blob | Request with case_id, scope_id, cut and blob descriptor, plus backup | Restricted storage repair and audit |

The import request pairs a ticket with a destination. A ticket binds installation, origin, case_id, scope_id, generation, entry, authority, source_store and tag. The destination binds installation, origin and authority. A restored case keeps its logical ID. Reopen it to obtain its current origin, scope and generation before resolving any reference. The destination operator supplies local configuration to the native import and verification tools.
