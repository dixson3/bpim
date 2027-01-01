# Casefile 1.0.0 migration inventory

This guide maps the native HTTP service and CLI to the installed `bpim.casefile` 1.0.0 package on Core 0.2.3. Use the [versioned member index](specs/casefile-v1.md#members) to find the caller, input, output check, refusal and proof for each operation. The [decision record](adr/0001-casefile-bdp.md) explains the boundary. The [manual coverage review](../conformance/CASEFILE-REVIEW.md) tracks outstanding evidence. The contract and review are repository references. The native instructions below also travel in the Rust source distribution.

## Discovery and dispatch

Start at the configured origin plus `/casefile/` even on an empty installation. A service or data signpost returns `Link: </casefile/>; rel="urn:bpim:casefile"; type="application/json"`. Resolve only this local path against the configured origin. `links.serviceMeta` points to `sys/capabilities`. Core 0.2.3 and its pinned revision govern the envelope. Version 1.0.0 of `bpim.casefile` governs the package. Its URI authority is `https://bpim.dev/packages/bpim.casefile` at revision `1.0.0`. The URI identifies the package and is never dereferenced.

The capability response advertises the fixed `service-desc` link. GET `sys/packages/bpim.casefile/catalog` relative to the service. GET each `members[].id` in this same scope. The quoted ETag and `id.rev` identify the SHA-256 of the compact JSON body serialized by the provider with ordered object keys. Supply `If-None-Match` for a 304. The service does not allocate a case on discovery. The typed client pins the complete installation, checks the configured origin, link, Core profile, package authority, signatures, examples, ids, revisions and validators, then rechecks before provision. Any representation drift requires a compatible client build. Authenticated requests never follow redirects or switch to native routes. `Client::casefile()` returns the negotiated handle. Its `catalog()` gives the checked contract and `reflect()` gives operation bodies.

POST `{member.id}/-/call` with `Content-Type: application/json`, `Accept: application/json`, and a Core Request. `arguments` is a closed object. `idempotencyKey` is 1–200 ASCII letters, digits, underscores or hyphens. Bearer authentication establishes the principal. `calledBy`, `causedBy`, `metadata` and `provenance` use the ordinary Core envelope rules and convey no authority. `bdp-cause` and `bdp-call-id` correlate replies. Success uses HTTP 200 and `outcome.value`. A declared HTTP 409 failure uses `outcome.error`, package kind, code and retry instruction. A Core problem uses `application/problem+json` outside the reply. Correct malformed JSON, duplicate fields, invalid parameters and media negotiation before retrying. Authenticate on 401. Treat 404 as opaque. After a transport failure or 503 reuse the original provision key and title. A conflicting title requires a new intent. Never treat absence or refusal as permission to invoke a native route.

## Route selection

For each row of the [65-member inventory](specs/casefile-v1.md#members), use these transport rules to move a caller from `/bpim/v1`. A native call and a package call use different envelopes. Keep the original transport on an unresolved write until you have compared the disposition and exact intent. Cross-transport receipt assertions are limited to the named fixtures.

| Existing selection | Casefile call and Rust entry | Change at the boundary |
| --- | --- | --- |
| Package inspection | `Client::casefile` then `reflect` | The public descriptor and catalog have no native create step. Read the declarations before acquiring a case. |
| Native create, list, open, candidates, ready and references | The registry table below, through `provision`, `list`, `open`, `candidates`, `ready`, `resolve_pin`, `show` | Keep the principal and original create intent. Replace the native case path with the opened case. Preserve exact historical revisions. |
| Native guarded operation with the same name | `CasefileClient::guarded(name, key, &command)` for every W row, including start-child, guards and ownership | Move scope and installation generation into the observed case. Move the revision map to `expected`. Keep only operation fields in `input`. Put the request ID in `idempotencyKey`. The native reply carries the value. Retain the package receipt as well when using the managed handle. |
| Legacy unguarded operation | Read `guard_state`, review the adoption baseline, then enroll under the owner's observed heads | A legacy occurrence and duration alone cannot claim managed work. Authorize a run and use its exact head set. Rebuild transitions with observed private acquisition material. Old unguarded bytes cannot express a guarded replay. |
| Native definition profile and validation | `definition_profile`, `validate_definition` | Put the source fields under `definition` beside `case`. Validation is safe. Publication and invocation are guarded. |
| Workflow state, immutable records and checkpoints | Use the R rows. `decision_record` takes the authorized decision-family member name, `archive_status` reads status and `recover_case` reads case-recovery | Send the named read arguments directly, without a write body. For submission-context pass the attempt and head. For a historical record use the exact revision. For owner-status pass the owner resource ID. |
| Claim private start receipt, reconcile or settle | `recover_starts`, `lookup_child`, `replay_child_start`, `settlement_command` and `continuation_decision` | Lookup and command builders do not create another operation. Submit a verified settlement with complete and a continuation with decide-plan under the separate designated principals. |
| Native status and activation | `archive_status`, `restore_status`, `activate` | A status query grants no authority. Bind the verifier permit to the exact claimed destination and cut before activation. Reactivation at another address needs a fresh open. |
| CLI-only or operator work, ordinary scopes | [Operator field mapping](#operator-field-mapping) and [archive guide](native-archive.md) | Keep installation, physical transfer, import, signed comparison, public inspection and repair under separate credentials. No catalog member copies an operator's private files. Ordinary scope creation and ordinary Core data operations keep their own policy. |

In the native syntax below, the short operation bodies describe the original inputs. The installed signatures control managed calls. The W rows supply all managed operations even where the short native table shows only the older shape. Where the native workflow adapter accepts the guarded form, add `scope` with the exact case address and `expected` alongside the operation fields. The HTTP adapter strips `generation` into the selected case. The CLI sets it from `--generation`. A plan base is a resource pin. It cannot replace that number.

### Rehearse the migration

Use an isolated disposable installation. Follow [provider setup](native-provider.md) and [the enrollment rules](native-guards.md). Install with the administrative and installer roles in order. Start `bpimd` with the application connection only. Keep the installer and verifier logins out of the service environment. Reuse the native UUID returned by the original creation. The shell expects the installed binaries, the test origin and an authorized synthetic owner credential in the environment.

```sh
set -eu
bpim create --request-id native-example-7 --title 'Inspect release'
bpim list
: "${CASE_ID:?set the visible ID printed by list}"
bpim open "$CASE_ID"
bpim definition-profile "$CASE_ID"
```

Before changing the case, negotiate the installed package. The following Rust fragment is suitable inside an async function returning `Result<(), bpim::Error>` with a caller-supplied `&bpim::Client` named `client` and a visible `&bpim::CaseId` named `id`.

```rust
let api = client.casefile().await?;
let opened = api.open(id).await?;
let state = api.guard_state(&opened).await?;
let snapshot = api.process_checkpoint(&opened).await?;
assert_eq!(snapshot["generation"], opened.generation);
let _ = state;
```

For an older installation, stop writers, retain the database and matching blob store, and use the [upgrade procedure](native-provider.md) and [predecessor checks](#protected-child-starts-and-recovery-a2-a3-a4-a6). Read the guard baseline again after restart. Keep the original generation and enrollment intent while reconciling a lost response. Use [ownership](native-ownership.md) for the live claim, heartbeat and release or handoff, [processes](native-processes.md) for invocation and [decisions](native-decisions.md) for submission and review. Stop on any failed profile or receipt check. For a source that still serves work, run the [guard rehearsal](../conformance/consumer-v1/README.md#guard-cycles) before the [sealed export and offline check](native-archive.md). To rehearse a lost child reply and serial continuation use the [public recovery supplement](../conformance/consumer-v1/README.md#public-recovery-supplements) on a separate disposable database.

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

## Native workflow inventory and installed profiles

`workflow` posts to `I/workflow/{operation}` with bearer, `Idempotency-Key`, installation `generation` and the operation fields below. The key identifies an intent within actor and case history. Preserve it on ambiguous completion. Keep generation separate from each plan base, occurrence revision, attempt ID, proof, archive cut and restore evidence. The native HTTP 400 validation details, 403 role denials, hidden 404, 409 conflict or guard and 503 retry semantics remain specific to the native request. For a negotiated call inspect the Core Problem or declared Casefile outcome. For native definition validation, inspect the typed `field` and `cause`. The table records native inputs. Only installed members in the negotiated catalog accept managed requests.

| Native route or workflow name | Inputs in addition to the case | Installed mapping or operator prerequisite |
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

The native `bpim.workflow-definitions/1` and mounted `bpim.mounted-process/1` profiles have independent compatibility checks. The Casefile client can validate and publish definitions, invoke an approved edition, and read its pinned template, run and submitted results. [Process contract](native-processes.md)

Native generation accompanies every workflow payload. Export, status and verify take the operation name as their native key. On the installed service, status is a read. Export and verify are guarded commands. Ordinary allocation keys, principal-scoped provisioning keys, case command keys, lease tokens and restore receipts occupy distinct domains. Keep the original command, generation, principal and key together on retries. An occurrence revision selects the work, an attempt ID names a lease and the token proves possession. A state transition does not rewrite a historical resource revision. The native definition profile supplies profile, formats, targets, scope and operations. Publishing and invoking check that profile first. The storage profile covers the cut, blob and restore rows. The registry and reads profiles can operate before storage is attached.

## Protected child starts and recovery (A2, A3, A4, A6)

bpim.casefile 1.0.0 advertises child and lifecycle members at Core 0.2.3. Clients check the entire catalog and signatures on discovery. Install schema 12 before opening traffic. The installer checks the previous receipt and commit functions before changing them in the same transaction. A v10 or v11 store requires upgrade. Restart verifies the new function bodies and runtime grants.

| Member | Authority | Result |
| --- | --- | --- |
| `start-child` | Current nonhuman worker holding the parent occurrence | Binding, process, invocation and step pins in a guarded receipt |
| `case-recovery` | Case owner or participating worker | All owner-visible or caller-owned bindings at a locked journal cursor |
| `recover-start` | Original enrolled worker | Caller-scoped recovery with private start and claim receipts in the same generation |

The plan author pins both editions and approves a named entry under `body.child_hooks`. It specifies the parent edition, exact step, child edition, selector, definition digest, subject digest and cycle. The calling worker supplies the observed active-plan, occurrence and acquisition head revisions, the parent invocation, occurrence, run, attempt, plan and definition pins, and the acquisition proof. The subject also appears in `bindings`. Compute the input digest over the serialized ordered bindings object using SHA-256 and lowercase hex. The fixture shows the complete guarded request. [Public client example](../tests/support/delivery.rs)

`invoke-definition` continues to allow separate runs under different keys. For `start-child`, the case, pinned parent invocation, owner occurrence, hook, plan and cycle identify a single allocation. The provider checks the acquisition at the database clock, commits the binding, child, caller links and receipt together, and rejects a second key for that allocation. A different parent invocation may use the same editions and subject. An input change under a committed key conflicts. Invalid pins, a stale head, expired authority or a conflicting reservation leave the cut intact.

After losing a reply, create a new authenticated client, discover the package and call `recover_case(&id)`. Each row links the approved plan, pending proposals, historical pins, ownership and evidence to one child invocation. Read the current deadline and effective status at the returned database time. The original attempt, current holder, child result and delivery state have independent lifetimes.

The original worker can call `recover_starts(&id)`, select the binding by its exact parent and hook, then pass that row to `replay_child_start`. This resends the accepted key, command and expectations and checks the call and transaction IDs. On expiry, the receipt still identifies the child. A new allocation requires a live acquisition. Treat the private response as a credential. Public recovery omits the private input, operation key and acquisition token. Missing or unauthorized reads return a declared failure. [Recovery and race cases](../tests/support/delivery.rs)

## Interrupted delivery and settlement (A2, A3, A4, A6)

The delivery fixture uses the existing protected `complete` operation. Its parent has a required child hook on the implementation occurrence. Child success leaves the parent open and integration blocked. The worker can stop here. A fresh `Client` opens the discovered Casefile package with `recover_case(&id)`. Use `CasefileClient::lookup_child(&cut, parent_id, hook, &plan, generation)` to select the invocation by its exact parent ID, hook, plan pin and generation. Reject missing or ambiguous matches. Compare `ownership.current.original_active` and the deadline at the database cut with `run.body.state`, `delivery.state`, `pending` and `delivery.ready`. The child output alone conveys no authority.

The originating worker calls `settlement_command(&id, parent_id)` through protected recovery. Pass that intent to the assigned submitter. The fixture uses distinct worker and submitter principals, so the submitter sends a null token. When the worker is also the submitter it needs its original claim proof. Treat both protected reads and their derived commands as private. The designated submitter calls `guarded("complete", "settle", &intent)`. This accepts the delivery fixture's commit projection and returns `settlement` and `successor` alongside the submission, evidence, outcome, audit and retired head. [Executable example](../tests/support/settlement.rs)

`submission.evidence.settlement` pins the binding, observed parent process revision, completed child revision, invocation, subject and child evidence. Its `output` carries the producer dispatch, acquisition, accepted submission, digest and commit value. The provider derives these fields from the bound process under the case lock. It checks the original attempt, current grant and submitter, generation, active plan, unexpired lease, dispatch, projection and prerequisites. A pending decision on that base blocks acceptance. The normal result names the child evidence ID. A single transaction commits the receipt, audit, acceptance, acquisition retirement and one newly eligible successor. A commit failure rolls them all back.

After reply loss, recover the same intent and retry with the original submitter. The original acknowledgment identifies the same released occurrence. Changed evidence conflicts even with a fresh key. `delivery.observed_run`, `child_outcome`, `settlement`, `submission`, `audit` and `released` preserve the observed pins for offline inspection. `delivery.ready` describes current eligibility and can change when integration begins. An unfinished or failed child lacks a successful projection. A completed parent already has its deciding outcome. The [expiry test](../tests/support/delivery.rs) covers a successful child whose parent attempt expired before acceptance.

**Operator hold.** If `delivery.hold` is true, leave the original binding, child and evidence intact for operator reconciliation. An expired, revoked or replaced attempt cannot settle or launch another child. A replacement claim has no settlement authority. Exact start replay only retrieves the historical receipt. Recovery never transfers ownership, restarts work or releases the successor automatically.

## Held child and named continuation (A2–A4, A6)

The [delivery examples](../tests/support/continuation.rs) use synthetic observations. The scripted caller simulates the repository and workspace. The provider records who reported each observation and checks it against the authorized work. No repository, issue tracker or filesystem action runs on behalf of a case.

1. The assigned child submitter calls `complete` with `verdict` set to `failed`, a null amendment and `submission.evidence.hold`. The hold names `reviewer`, the original `subject`, the two remaining checks `["verify-commit", "check-effects"]` and nonempty `effects` describing the interrupted work. The provider consumes the acquisition and leaves the single-step child exhausted. It writes the failed outcome, submission, evidence, audit and a pending proposal together. The named reviewer must be an eligible human in the plan gate, independent of the worker and submitter. Remaining budget confers no approval.
2. Reopen with `recover_case(&id)` and inspect the binding's `continuation.request`. Its subject commits to the request context, including case, generation, current plan and policy revisions, parent invocation and attempt, child definition and digest, hook and cycle, original submission, effect evidence, reviewer, outstanding checks and choices. The original invocation and process run remain at `invocation` and `run`. The held attempt and its evidence remain available after resolution. `delivery.hold` also identifies cases that require reconciliation after the original parent claim ends.
3. The reviewer compares those facts with the evidence, then calls `CasefileClient::continuation_decision(&case, row, reviewed_subject, "continue")` or selects `"stop"`. Send the command through `guarded("decide-plan", key, &vote)`. This variant requires `input.continuation` equal to the reviewed subject. It resolves the pinned proposal without advancing the active plan. A stop closes the request permanently. Continuing records one decision and allocates one linked child with a distinct invocation, run and occurrences under the same pinned edition and subject. A changed base, policy, generation, request, actor or original acquisition refuses the transition. Exact replay returns the original decision and audit references.
4. Claim the replacement independently. On success `submission.evidence.satisfied` must echo the issued `release`, bind `verify-commit` to the projected commit and give a fresh `check-effects` report. The original failed output cannot satisfy these checks. Recover a fresh `settlement_command` and submit through the original parent's designated submitter. Its settlement proof also pins `held`, `decision` and `release`. The provider verifies the replacement's dispatch, attempt, submission and evidence against that chain. A held child, a human answer by itself or an expired parent leaves integration blocked.

The public cut includes the pending version, closed version, named decision, immutable release, held and replacement outcomes, historical evidence, acceptance records and their audit identities. The protected start reply identifies only the historical allocation. On expiry, preserve the pending decision and evidence for operator reconciliation. A new grant cannot authorize the old continuation, refresh the original binding or reopen a closed request.

## Simulated delivery observations

For the bound delivery steps `integrate`, `retain` and `cleanup`, the case owner's guarded `authorize-run` stores a typed intent on the run before claim. Its binding, case, generation, occurrence, designated actor, subject and precondition identify a single action. The integration subject is the child's tested commit. Retention names the accepted child and evidence. Cleanup names the synthetic workspace and the retention receipt. Retention requires the integration receipt and cleanup requires retention.

The assigned submitter sends `complete` with the original commit and `submission.evidence.observation` containing the intent pin, action, case, generation, occurrence, attempt, subject, actor, precondition and observed result. Integration, retention and cleanup accept `integrated`, `retained` and `cleaned`, respectively. A changed subject, wrong submitter, stale pin or reused observation conflicts. The guarded reply includes the evidence receipt. Retry the accepted command and key to recover the same acknowledgment. The `effects` map in `recover_case` exposes pending and ready work, the original intent, receipt, submission, outcome and audit. After integration, cleanup stays pending until retention succeeds. These records describe the fixture's synthetic results only.

The [continuation fixture](../tests/support/continuation.rs) exposes `held` for a pending cut and `history` for either terminal route. It starts a fresh process before and after the decision, again for settlement and between the delivery actions. Both helpers leave the caller's installation live for archive checks. Preserve each binding, request, decision, accepted projection, effect intent and receipt by exact reference through offline inspection.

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
