# Casefile v1 contract

This specification describes **`bpim.casefile` 1.0.0** at BDP Core **0.2.3**, revision `8d9cab6765af898f67e88cd91fd2e09aa3767eaa`. It records the issue 7 implementation reviewed on 2027-01-01. The [decision](../adr/0001-casefile-bdp.md) covers the design. The [review and reverse index](../../conformance/CASEFILE-REVIEW.md) covers observed behavior and open evidence. Release status belongs to the release report.

The Casefile maintainer owns these requirements. Each **CF** identifier is stable within v1. `CF-` followed by the uppercase member name identifies the row for that operation. Retain anchors on editorial changes. A replacement must link to the previous requirement and state which callers must change.

## CF-Discovery

A1, A5 · [D1](../adr/0001-casefile-bdp.md#d1-pin-the-service-and-the-package-a1-a5) · [P1](../../conformance/CASEFILE-REVIEW.md#p1)

1. Configure an origin, credential and supported Core revision from trusted configuration. `Client::casefile()` can start without a case. `casefile_from_scope()` first validates the scope against that origin and its signpost. Use `/casefile/` and its `service-desc` relation. Bind the service to the configured origin. The authority URI identifies a package. Dereferencing it or accepting a replacement origin could expose credentials.
2. Fetch `sys/packages/bpim.casefile/catalog` there. Require the exact package, authority, Core revision, data template, limits and HTTP rules. Compare `required`, `optional`, all member IDs, names, profiles, safety, schemas, errors, examples and revisions to the supported catalog. Check each retrieved body against its pin and signature. Check the JSON representation, revision header, ETag and correlation. The Rust Client verifies the installation before returning a handle. An installed consumer must also check its own capabilities and fixture pins before dispatch.
3. Stop on any unsupported declaration, mismatch, redirect, replacement address, missing operation, incompatible process profile or invalid response. Diagnose the failed layer and obtain a compatible service before trying again. Never downgrade to ordinary storage or a native call. A valid descriptor alone says nothing about a caller's permissions.

The required profile declarations are `registry`, `reads`, `guards`, `ownership`, `decisions` and `generations`. The optional declarations are `definitions`, `bpim.mounted-process/1` and `bpim.casefile-process/1`. The installed catalog also groups operations under `bindings`, `archive` and `restore`. Optional grammar support, storage configuration and per-call admission are separate checks. The current Rust handle compares the **whole** supported catalog. The short required list cannot authorize a partially matched handle.

## CF-Wire

A1–A6 · [Service declarations](../../src/casefile.rs) · [Client checks](../../src/casefile_client.rs) · [Native field mapping](../native-casefile.md#field-and-refusal-mapping)

From the service root, POST the negotiated member ID followed by `/-/call`. Use `application/json` for Content-Type and Accept. Core supplies `Request`, `Reply`, `Problem`, discovery, resources and correlation. Casefile supplies the argument record, success type and declared failure. Preserve the ordinary Core limits and reject duplicate fields. The service advertises a 6,291,456 byte request ceiling and 16,384 bytes of context. A command key matches `^[A-Za-z0-9_-]{1,200}$`. Read keys correlate requests. A read can observe later state when repeated.

An example public probe follows. Run it from a configured test installation with `BPIM_BASE_URL` set to its origin. `curl` must not follow redirects. Check responses before using them. This example prints only names and counts. Use the negotiated Client for mutations.

```sh
set -eu
origin=${BPIM_BASE_URL:?configure the installation origin}
service=${origin%/}/casefile/
curl -fsS "${service}sys/packages/bpim.casefile/catalog" |
  node -e 'const c=JSON.parse(require("fs").readFileSync(0)).body;console.log(c.package,c.version,c.members.length);for (const m of c.members) console.log(m.name,m.profile,m.binding)'
curl -fsS -H 'Content-Type: application/json' -H 'Accept: application/json' \
  --data '{"arguments":{},"idempotencyKey":"describe-1"}' \
  "${service}sys/packages/bpim.casefile/reflect/-/call" |
  node -e 'const r=JSON.parse(require("fs").readFileSync(0));if(r.outcome.kind!=="success")process.exit(1);console.log(r.outcome.value.length)'
```

For each inventory row `m`, the concrete wire example is `catalog.body.members.find(m => m.name === operation).example`. Take its `request.arguments`, combine it with the real values described below, and use its `reply.outcome.value` as a **shape**. Sample pins are illustrative. Obtain current pins from earlier responses. `arguments`, `success`, `guard`, `binding`, `lifecycle`, `key`, `safe` and `rev` identify the schema, role and state rules for that example. Read the GET operation's `body.signature` and `reflect` together with that row. The shared failure schema and example are `catalog.body.failure` and `catalog.body.failureExample`.

A minimal new intent is `{"arguments":{"title":"Check one change"},"idempotencyKey":"review-1"}` for `provision`. Reuse the returned `{id,address,generation,state}` exactly as `case`. An `open` uses `{"arguments":{"id":"00000000-0000-4000-8000-000000000001"},"idempotencyKey":"lookup-1"}` with the actual case ID. A guarded command carries `arguments.case`, `arguments.expected` and `arguments.input`. For example, derive the `grant-worker` envelope from a real opened case and a locally enrolled test identity as follows.

```js
const request = {
  arguments: { case: opened, expected: { assigned: false }, input: { worker: assignedWorker } },
  idempotencyKey: "team-grant-1",
};
```

Transmit a command only when its declared guards and the actual state agree. Use the typed contract for the exact expected heads. A required absent head is `null`. A missing entry and a present `null` have different meaning. A returned reference carries `id` and `rev`. Keep storage address, logical case UUID, revision UUID, generation, guard cycle, run, occurrence, attempt and grant separate. A pin resolver requires the returned scope and exact revision. An unpinned `show` reads the current head and is unsuitable for reconstructing an earlier decision.

### CF-Example

For a state-changing example, have the actor acquire the actual occurrence and retrieve its authorized submission context. Read the current plan and policy through the same installation. Construct the command from current pins, then call the selected member once. For a negative control use the original observation after an authorized competing dependency has committed. Check the refusal and compare both the history length and the current occurrence. The [operator commands](../native-casefile.md#rehearse-the-migration) and [the live consumer](../../conformance/consumer-v1/check.mjs) show how to set up those observations.

| Example | Inputs to preserve or replace | Independent postcondition |
| --- | --- | --- |
| Claim and replay | Pin the occurrence and `workflow/run/{run}`. Read the ownership revision or its absence. Check `duration_seconds` is an integer from 1 through 3600. Keep the key and expected map constant across a lost response. | The two observations identify the same attempt. A competing live holder cannot create a second accepted acquisition. |
| Plan race | Use the controller's observed proposal and base for both authorized decisions. Keep each person's own principal and key. | One winner, one decision pin and one audit. A subsequent decision against the same base must not advance the journal. |
| Submit against a changed dependency | Use the original submitter and prior dispatch with the earlier occurrence head. Recheck after the dependency change. | Inspect `outcome.error` or the hidden refusal under the role. Reopen and obtain the current head. Verify there is no new submission or projected output. |
| Conflicting replay | Change the output under an accepted key without claiming another attempt. | The original receipt and projection remain byte-equivalent under the declared serialization. Check the journal cursor too. |
| Reopen on another generation | Save the original UUID, historical revision and current address. Open the UUID at the authorized destination after activation. | Compare generation and address independently. An exact historical pin remains resolvable through the appropriate reader. Old acquisition material cannot change the new state. |

A member may require additional pins. The operation's `guard` specifies their resource keys and the point at which they are observed. Enrollment, for example, checks `heads` and `workers`. A proposal checks the current policy and plan base. Child dispatch checks the parent occurrence, plan and run with the selected edition and input binding. Blob registration and activation use an empty expected map while still validating content or proof. Do not guess a head from a similar request.

## CF-Authority

A2, A3, A5 · [D2](../adr/0001-casefile-bdp.md#d2-keep-case-identity-and-execution-authority-distinct-a2-a3) · [permission limits](../../conformance/CASEFILE-REVIEW.md#p5)

The Bearer principal authorizes calls. `calledBy`, `causedBy`, headers, metadata, provenance, display names and private lease material cannot assign a role. The principal that creates the case, its named worker, its named submitter and an eligible human have distinct duties. A human may decide only within the configured gate and independence rules. The observer must be the answering human for this request. An address shared with another installation or a similarly named resource in a neighboring scope is insufficient.

For a protected change, bind the case, current address and installation generation. Under the case lock recheck current authority and the affected state after waiting. Database time determines lease expiry. Compare the published operation's `guard.expected` against the actual head set for this invocation, including the plan, current subject, target run and attempt where applicable. A worker with an expired or replaced lease cannot resume work by presenting the old token. Keep the original outcome of a competing decision, its audit and the absence of a second effect observable at the same cut.

### CF-Replay

- **R** means a safe read or validation. Authorize the current request, keep exact pins for historical comparisons and refresh volatile cuts before making a new decision. A safe read can expose private material to its designated reader.
- **P** means provisioning. Bind principal, registry key and title. Replay returns the original case. A changed title under that key conflicts.
- **W** means a guarded intent. Send the original principal, key, member, case, generation, normalized arguments, opaque evidence and expected revisions again after an ambiguous response. The service reauthorizes receipt access. Matching committed intent can return the original call and transaction despite subsequent head movement. A changed payload under that key conflicts. A caller with a new intention needs fresh state and a different key. Receipt visibility can end on revocation or retirement. A replay does not extend a lease, renew a reservation or authorize the next command.

The provider records a successful write, audit, receipt and state changes together under its applicable operation contract. The consumer verifies the result against the original intent and its public evidence before advancing. Keep the returned call ID and cause for correlation. HTTP delivery count cannot measure accepted submissions.

## CF-Refusal

A1–A6 · [wire problems](../../src/wire.rs) · [declared errors](../../src/casefile.rs) · [error to case index](../../conformance/CASEFILE-REVIEW.md#error-lookup)

| Observation | Meaning and caller action |
| --- | --- |
| Admission fails or `incompatible-installation` | Stop before the business POST. Recheck descriptor, catalog, installed profiles and origin under P1. |
| 400, 405, 406, 413 or 415 | Correct the closed arguments, operation, media or sizes. Inspect the Core problem before changing anything. A native definition error has its own field diagnostics. |
| 401, 403, 404 | Authenticate, seek the proper grant, or check the caller's own case and exact pin. Preserve opaque absence. Do not enumerate peers or change principal to recover someone else's private receipt. |
| 409 with `outcome.kind` equal to `failure` | Read the `bpim.casefile` code and `retry` equal to `after-state-change`. Apply the relevant review row. Repetition does not repair a failed guard. |
| Lost reply, timeout or 503 | Inspect the private receipt or retry the same intent and key. A later conflict needs reconciliation before any new command. For a safe call, observe a fresh cut. |
| 200 | Check correlation and the declared success value, including typed pins, principal, producer and generation. Stop if a relation fails. A valid JSON shape alone cannot settle a case. |

For example, a declared failure has `{"kind":"failure","error":{"kind":"bpim.casefile","code":"request-conflict","retry":"after-state-change"}}` inside `outcome`. Reopen the original case and compare the recorded request. A missing acquisition after restore requires fresh authority. A held child needs a distinct authorized continuation.

## CF-Registry

A2 · [P2](../../conformance/CASEFILE-REVIEW.md#p2) · [case and exact reads](../native-casefile.md#installed-operations)

Retain one case ID across plan revisions, invocations and generations. Use the address and generation returned by the current `open` for every new call. Resolve references against that case. Follow the prerequisite from the dependent, then show the pinned prerequisite instead of looking up the newest object by name. `candidates` and `ready` report the authenticated worker's current opportunities. An empty result grants nothing. Enrollment establishes protected workflow ownership. A worker grant and authorization for a specific run confer different permissions.

## CF-Acquisition

A2, A3 · [P3](../../conformance/CASEFILE-REVIEW.md#p3) · [ownership](../native-ownership.md)

Authorize a run for the intended occurrence, worker and submitter. Claim with the affected revisions or required absence. A live interval requires `deadline > database time`. Heartbeat the exact attempt with its token, head and run. Release ends that acquisition. Handoff reserves the target. Redeem creates a separate attempt. A revoked run, expired lease or stale reservation does not confer authority through an earlier receipt. Use only the matching owner or recipient for cancellation or expiry as declared. On refusal inspect the current assignment before a new claim. Keep tokens and private receipt data out of inspection reports.

## CF-Decision

A2, A3 · [P4](../../conformance/CASEFILE-REVIEW.md#p4) · [decisions](../native-decisions.md)

The owner configures gates and proposes a plan at an exact base. A qualifying human makes the named decision. Neither a proposal nor a principal's ability to edit the plan establishes approval. The submitter uses the acquired attempt and observed head from `submission-context`, the active plan and required evidence. A dependency, policy or human decision committed first can invalidate the submission. Recover its exact submission, evidence, outcome, proposal, decision and audit pins before scheduling the next occurrence. A failed attempt, an outstanding amendment, a rejected proposal and a closed occurrence are distinct facts.

## CF-Cycle

A2, A3 · [P4](../../conformance/CASEFILE-REVIEW.md#p4) · [guard generations](../native-generations.md)

Bind both hook selectors, process sources, policy, edge and subject to the sealed cycle. Bind the response to the exact request and human, then project it using that person's observer grant. Check request, subject, actor and choice against the durable answer. For each output check the actual dispatch, step, occurrence, attempt, submission and digest. A new plan in cycle B leaves cycle A readable. Its approval and review cannot count toward B. A failed mandatory review with zero rework leaves its child exhausted, its outputs empty and the dependent blocked. Resuming a case must preserve the blocking run. Distinguish that failure from a definition that allows a bounded retry.

## CF-Definition

A2, A5 · [P6](../../conformance/CASEFILE-REVIEW.md#p6) · [process grammar](../native-processes.md)

Read `definition-profile` before validation, publication and invocation. A native definition uses the advertised native grammar. A portable mounted process carries source identity, digest, role references and process selection. The casefile process profile adds the checked plan and case bindings. Validate the declared format and target at the exact source before publication. Invocation requires an approved matching plan and a pinned definition. Ordinary invocation under a different key may create another run. Retain the producing run, step, attempt and submission for each projection. Acknowledging a syntactically valid submission cannot by itself establish typed success.

## CF-Binding

A6 · [D3](../adr/0001-casefile-bdp.md#d3-bind-outputs-to-their-producers-a2-a3-a6) · [P7](../../conformance/CASEFILE-REVIEW.md#p7) · [delivery guide](../native-casefile.md#protected-child-starts-and-recovery-a2-a3-a4-a6)

`start-child` consumes the authorized parent's exact binding, hook, run, occurrence head, attempt, token, plan, definition, subject and input digest. Persist the original key. On a lost response a new Client opens the same case ID, calls `recover_case`, selects the exact parent and hook and checks the stored binding. The original worker can call `recover_starts` and `replay_child_start` for the private receipt. A lookup with two candidates is ambiguous. Stop instead of selecting the newest one.

The parent worker checks the current recovery row against the child invocation, terminal child run, selected output, evidence and subject. Use `settlement_command` and the authorized parent submitter's `guarded("complete", …)` with the same command on reply loss. One settlement permits one integration successor. A completed child with an expired or replaced parent acquisition is an operator hold. Preserve the original binding, result and producer. Inspect `delivery.hold` and the current versus observed run. Reconcile the original receipt and parent authority before any guarded action. Never transfer the old grant or launch a replacement to clear a hold.

A held child's unresolved request requires the eligible named human's decision. Check the request and decision against the original subject, release and replacement proof. The parent cannot silently count a failed attempt as success. Check integration, retention and cleanup receipts separately. See the [continuation sequence](../native-casefile.md#held-child-and-named-continuation-a2a4-a6) and [serial supplement](../../conformance/consumer-v1/README.md#serial-parent-experiment).

## CF-Cut

A4, A6 · [D4](../adr/0001-casefile-bdp.md#d4-carry-durable-evidence-through-recovery-a4-a6) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) · [archive operations](../native-archive.md)

The owner protects the current head when tombstoning and supplies measured bytes when registering content. Close admissions, drain outstanding obligations, seal once and record the resulting fixed cut. Use `export`, `status` and `verify` at that cut. Distinguish the physical availability of every registered byte from the authority to activate a destination. Inspect the copied public archive with an independently delivered digest or anchor. Reject missing, modified or incompatible evidence before opening a reader. The offline reader has no live authority and cannot mutate, settle or retire.

## CF-Generation

A4, A6 · [P9](../../conformance/CASEFILE-REVIEW.md#p9) · [generation revalidation](../casefile-generation-revalidation.md) · [archive and restore](../native-archive.md)

Verify the imported image against the locked source and destination under the dedicated verifier role. An imported case starts replay-only. Inspect `restore-status`, check the signed permit and private digest, and activate using the matching destination. Preserve ID and predecessor pins while changing generation, authority and address. Reopen at the destination before making a claim. Historical ownership, worker credentials, observer grants and old addresses cannot be used as current authority. Retire the verified source conditionally using its exact cut, scope and publication identity. Preserve physical evidence and the original intent if a response is lost. Apply the operator recovery procedure to an unfinished intent.

## CF-Supplement

A3–A6 · [P10](../../conformance/CASEFILE-REVIEW.md#p10) · [consumer boundary](../../conformance/consumer-v1/README.md#public-recovery-supplements)

A synthetic consumer records original launch, store, generation, run, occurrence, attempt, session, turn, ownership and deadline. It must check explicit worker and writer closure, exclusive writer, envelope and post-format digest before the first successful delivery. A file alone gives no authority. On missing evidence persist the original attempt, reason and action in detail and summary. A reopened reader must see the same hold without dispatching, submitting or settling. After durable acceptance replay the frozen command and require the original receipt even when local bytes drift. Reject a changed submission or unauthorized actor. The separate serial parent exercise checks the three successors in order. These are public supplements to the consumer tests. They introduce no graph or session control operation into the package.

## CF-Boundary

A5 · [D5](../adr/0001-casefile-bdp.md#d5-limit-the-claim-to-reproducible-evidence-a1-a5) · [P5](../../conformance/CASEFILE-REVIEW.md#p5)

Use documented roles and ordinary requests against isolated synthetic scopes. Check an allowed ordinary change to establish a working service. Check the other team's refusal, absence of newly visible evidence and unchanged state through an authorized observer. Repeat the relevant protected effect through the installed interface. Generic resource membership does not grant a guarded operation. A functional assertion about a particular denial is narrower than qualification of the generic client surface. The [review](../../conformance/CASEFILE-REVIEW.md#p5) states the outstanding coverage.

## Members

This index covers the 65 members initially installed for v1. Resolve each row through [CF-Wire](#cf-wire) for its request, success and failure examples. The link in the last column identifies the governing clause and reviewed witnesses. Scope derives from the actual case except for the public and registry operations shown below. [CF-Authority](#cf-authority), [CF-Replay](#cf-replay) and [CF-Refusal](#cf-refusal) apply to every row. The [review](../../conformance/CASEFILE-REVIEW.md#reverse-lookup) connects a test or role back to these rows.

**Reading a row.** R lists the entire argument record, P the new case fields. W lists the fields inside `input`. Supply `case` and `expected` as siblings of `input`. An empty field set is an empty object. Keep the schema's required subset, nullability, nested shapes and exact member types. The [migration guide](../native-casefile.md#route-selection) describes the native entry points and CLI-only procedures. For Rust, direct readers use the member name in snake case unless the guide lists an adapter. Send W through `CasefileClient::guarded` or the documented helper.

### Registry operations 1

Client discovery and the native registry have different entry points. The principal supplies a title only for creation. Inspect the returned address, ID, generation and state together.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-reflect"></a>`reflect` | registry, public | R `{}` | Enumerate all installed signatures in order. Reject an altered declaration before acting. | [Registry](#cf-registry) · [P1](../../conformance/CASEFILE-REVIEW.md#p1) |
| <a id="cf-provision"></a>`provision` | registry, authenticated principal | P `title` | Create or return the existing case for the same title and key. Reject a changed title. | [Registry](#cf-registry) · [P1](../../conformance/CASEFILE-REVIEW.md#p1) |
| <a id="cf-list"></a>`list` | registry, visible cases | R `{}` | Return visible cases in ID order. Check the other principal’s case is absent. | [Registry](#cf-registry) · [P1](../../conformance/CASEFILE-REVIEW.md#p1) |
| <a id="cf-open"></a>`open` | registry, visible cases | R `id` | Resolve a visible UUID to its current installation. An invisible case stays opaque. | [Registry](#cf-registry) · [P1](../../conformance/CASEFILE-REVIEW.md#p1) |

### Registry operations 2

Use exact references to check guard, plan and record revisions through the active installation.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-candidates"></a>`candidates` | reads, worker | R `{}` | Find assigned cases with work. No assignment gives no candidate. | [Registry](#cf-registry) · [P2](../../conformance/CASEFILE-REVIEW.md#p2) |
| <a id="cf-ready"></a>`ready` | reads, worker | R `case` | Read actionable pins for this worker. An inactive case yields no ready work. | [Registry](#cf-registry) · [P2](../../conformance/CASEFILE-REVIEW.md#p2) |
| <a id="cf-resolve-pin"></a>`resolve-pin` | reads, visible case, exact address and generation | R `case`, `reference` | Resolve a local revision. Refuse a foreign address or obsolete generation. | [Registry](#cf-registry) · [P2](../../conformance/CASEFILE-REVIEW.md#p2) |
| <a id="cf-show"></a>`show` | reads, visible case, exact address and generation | R `case`, `reference` | Read the head or requested revision. Keep the returned resource ID and revision for later evidence. | [Registry](#cf-registry) · [P2](../../conformance/CASEFILE-REVIEW.md#p2) |

### Registry operations 3

Use an existing native installation only after reviewing its heads. Enrollment records the adoption boundary.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-guard-state"></a>`guard-state` | guards, owner | R `case` | Read the adoption baseline and worker set under owner authority. | [Registry](#cf-registry) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-history"></a>`history` | guards, owner | R `case`, `id` | Read visible revisions of one local resource. A revision from another case cannot establish this history. | [Registry](#cf-registry) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-enroll"></a>`enroll` | guards, owner | W `{}` | Check all observed heads and the worker roster before changing the admission rule. A pending native head change invalidates the baseline. | [Registry](#cf-registry) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-grant-worker"></a>`grant-worker` | guards, owner | W `worker` | Authorize the selected new worker. An existing assignment is a state conflict. | [Registry](#cf-registry) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-put-revision"></a>`put-revision` | guards, owner | W `body`, `id`, `kind` | Check the exact head or explicit absence and return the new pin. Reject managed topology edits. | [Registry](#cf-registry) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-create-occurrence"></a>`create-occurrence` | guards, owner | W `guidance`, `id`, `inputs`, `plan` | Create the named occurrence under the pinned plan and inputs. Reject an occupied name or stale plan. | [Registry](#cf-registry) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-add-dependency"></a>`add-dependency` | guards, owner | W `dependent`, `prerequisite` | Link an existing prerequisite to the dependent. Reject duplicates, cycles and stale heads. | [Registry](#cf-registry) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |

### Acquisition operations 3

Each run binds an occurrence, authenticated worker and submitter. Check the observed acquisition whenever the operation consumes one.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-authorize-run"></a>`authorize-run` | ownership, owner | W `occurrence`, `run`, `submitter`, `worker` | Grant the named pair against an absent run. Refuse conflicting run identity. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-revoke-run"></a>`revoke-run` | ownership, owner | W `occurrence`, `run` | Fence that run and its active ownership. Refuse a different observed run head. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-claim"></a>`claim` | ownership, named worker | W `duration_seconds`, `occurrence`, `run` | Issue one private attempt and deadline. Refuse a live holder, blocked occurrence or ineligible run. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-heartbeat"></a>`heartbeat` | ownership, named worker | W `attempt_id`, `duration_seconds`, `occurrence`, `run`, `token` | Extend the live acquisition. A timeout or takeover fences the caller. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-release"></a>`release` | ownership, named worker | W `attempt_id`, `occurrence`, `run`, `token` | End the exact live acquisition. A stale token cannot release its replacement. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-handoff"></a>`handoff` | ownership, named worker | W `attempt_id`, `duration_seconds`, `occurrence`, `run`, `target_run`, `token` | Reserve one target under both run heads. A failed transfer preserves the old owner. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-redeem"></a>`redeem` | ownership, named worker | W `duration_seconds`, `occurrence`, `reservation_id`, `run` | Consume the live target reservation once. Return a new attempt and token. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-cancel-handoff"></a>`cancel-handoff` | ownership, recipient or owner | W `occurrence`, `reservation_id`, `run` | Cancel only the matching reservation. Do not consume a later reservation. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |
| <a id="cf-expire"></a>`expire` | ownership, recipient or owner | W `occurrence`, `run` | Fence an overdue hold using database time. Refuse premature expiry. | [Acquisition](#cf-acquisition) · [P3](../../conformance/CASEFILE-REVIEW.md#p3) |

### Decision operations 4

The submitter supplies the actual attempt and head. A human decides at the observed proposal. The owner and worker cannot create that decision by submitting work.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-submission-context"></a>`submission-context` | ownership, assigned submitter | R `attempt`, `case`, `head` | Resolve the live grant at an observed head. A former submitter cannot use it to recover private rights. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-configure-policy"></a>`configure-policy` | decisions, owner | W `gates`, `legacy_base`, `plan_gate` | Install the policy with exact gate inputs and current base. Reject a stale policy. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-propose-plan"></a>`propose-plan` | decisions, owner | W `base`, `plan` | Record the proposed plan and base. A concurrent pending proposal can block replacement. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-decide-plan"></a>`decide-plan` | decisions, eligible human | W `base`, `continuation`, `decision`, `proposal` | Commit one eligible decision on the proposal and base. A prior close or missing approval blocks it. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-complete"></a>`complete` | decisions, named submitter | W `attempt`, `base`, `head`, `occurrence`, `run`, `submission`, `token` | Accept one typed submission under current authority. Verify token, attempt, run, plan, head, evidence and hook verdict. Reject a changed reissue or an unmet gate. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-submission"></a>`submission` | decisions, visible case, immutable subject | R `case`, `reference` | Read the pinned submission and its subject. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-evidence"></a>`evidence` | decisions, visible case, immutable subject | R `case`, `reference` | Read the immutable evidence for the submitted attempt. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-outcome"></a>`outcome` | decisions, visible case, immutable subject | R `case`, `reference` | Read the typed result and distinguish failure from success. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-proposal"></a>`proposal` | decisions, visible case, immutable subject | R `case`, `reference` | Resolve the exact proposed edition and predecessor. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-decision"></a>`decision` | decisions, visible case, immutable subject | R `case`, `reference` | Read the named human’s decision on that proposal. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-audit"></a>`audit` | decisions, visible case, immutable subject | R `case`, `reference` | Check the recorded actor and accepted command. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-failed-submissions"></a>`failed-submissions` | decisions, visible case, immutable subject | R `case`, `reference` | Locate the failed records for the exact occurrence revision. | [Decision](#cf-decision) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |

### Cycle operations 4

Check the current subject, current guard head and named human. A previous cycle remains historical.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-enable-guard"></a>`enable-guard` | generations, owner | W `dependent`, `owner` | Require the real owner and dependent edge. Reject a conflicting binding. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-seal-guard"></a>`seal-guard` | generations, owner | W `cycle`, `guard`, `plan` | Freeze the cycle and plan. Check both required hooks and their shared subject. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-answer-request"></a>`answer-request` | generations, answering human | W `choice`, `cycle`, `guard`, `request` | Bind the named human and choice to the outstanding request. A stale request cannot answer a new cycle. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-claim-observer"></a>`claim-observer` | generations, answering human | W `cycle`, `decision`, `guard`, `request` | Issue a grant to the answering person. Refuse a different observer. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-submit-observer"></a>`submit-observer` | generations, answering human | W `cycle`, `grant`, `guard`, `request`, `result` | Check the grant, matching answer and output before accepting the projection. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-close-occurrence"></a>`close-occurrence` | generations, owner | W `cycle`, `guard` | Consume the current completed hooks and release the dependent. Block on missing approval or failed work. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-reopen-occurrence"></a>`reopen-occurrence` | generations, owner | W `cycle`, `guard`, `plan` | Rebind a closed occurrence to a changed plan and reset the required work. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |
| <a id="cf-owner-status"></a>`owner-status` | generations, owner or named human | R `case`, `owner` | Display the current subject, blocked work and hooks to the permitted reader. | [Cycle](#cf-cycle) · [P4](../../conformance/CASEFILE-REVIEW.md#p4) |

### Boundary operations 5

The authenticated owner can inspect a locked evidence cut. Bind every public record to the same case and generation.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-evidence-authority"></a>`evidence-authority` | generations, owner | R `case` | Read the public evidence authority. Check it against an independent trust source. | [Boundary](#cf-boundary) · [P5](../../conformance/CASEFILE-REVIEW.md#p5) |
| <a id="cf-case-evidence"></a>`case-evidence` | generations, owner | R `case` | Obtain one consistent evidence view. Reject absence, drift or a different store when comparing cuts. | [Boundary](#cf-boundary) · [P5](../../conformance/CASEFILE-REVIEW.md#p5) |

### Definition operations 6

Check the edition and pinned outputs across reader processes. Verify storage availability independently of the definition profile.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-process-checkpoint"></a>`process-checkpoint` | definitions, owner | R `case` | Bind run observations to a consistent generation and cursor. | [Definition](#cf-definition) · [P6](../../conformance/CASEFILE-REVIEW.md#p6) |
| <a id="cf-definition-profile"></a>`definition-profile` | definitions, visible case | R `case` | Discover format, target, mount and operation support before use. | [Definition](#cf-definition) · [P6](../../conformance/CASEFILE-REVIEW.md#p6) |
| <a id="cf-validate-definition"></a>`validate-definition` | definitions, visible case | R `case`, `definition` | Check the supplied definition without publishing. Report malformed input separately from an unavailable profile. | [Definition](#cf-definition) · [P6](../../conformance/CASEFILE-REVIEW.md#p6) |
| <a id="cf-publish-definition"></a>`publish-definition` | definitions, owner | W `format`, `name`, `source`, `source_id` | Publish the exact declared source after validation. Reject unsupported formats and invalid role links. | [Definition](#cf-definition) · [P6](../../conformance/CASEFILE-REVIEW.md#p6) |
| <a id="cf-invoke-definition"></a>`invoke-definition` | definitions, owner | W `bindings`, `definition`, `plan`, `target` | Instantiate one approved target with exact bindings. Do not confuse a new request key with recovery. | [Definition](#cf-definition) · [P6](../../conformance/CASEFILE-REVIEW.md#p6) |
| <a id="cf-process-result"></a>`process-result` | definitions, visible case | R `case`, `reference` | Read the historical result, attempt list and producer pins. Missing values cannot be promoted to success. | [Definition](#cf-definition) · [P6](../../conformance/CASEFILE-REVIEW.md#p6) |

### Binding operations 7

Check the authorized worker and the binding observed at the provider cut. Named settlement and continuation are commands through complete and decide-plan.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-start-child"></a>`start-child` | bindings, parent worker | W `attempt`, `bindings`, `cycle`, `definition`, `head`, `hook`, `input_digest`, `occurrence`, `parent`, `plan`, `run`, `subject`, `token` | Start exactly one bound invocation under the live parent attempt. A plan, holder or subject mismatch refuses the start. | [Binding](#cf-binding) · [P7](../../conformance/CASEFILE-REVIEW.md#p7) |
| <a id="cf-case-recovery"></a>`case-recovery` | bindings, owner or participating worker | R `case` | Return visible bindings, delivery condition and continuation evidence at one cut. Reject a foreign case. | [Binding](#cf-binding) · [P7](../../conformance/CASEFILE-REVIEW.md#p7) |
| <a id="cf-recover-start"></a>`recover-start` | bindings, original worker | R `case` | Read the original acquisition receipt as its worker. The receipt conveys no renewed permission. | [Binding](#cf-binding) · [P7](../../conformance/CASEFILE-REVIEW.md#p7) |

### Cut operations 8

Keep the cut and the store identity with each command. A physical read can report an unavailable archive even when the cut exists.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-tombstone"></a>`tombstone` | archive, owner | W `expected_head`, `id` | Compare the current head before retiring a local revision. Preserve pinned history. | [Cut](#cf-cut) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) |
| <a id="cf-register-blob"></a>`register-blob` | archive, owner | W `base64`, `digest`, `length` | Check actual decoded length and digest before registration. Require attached storage. | [Cut](#cf-cut) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) |
| <a id="cf-close"></a>`close` | archive, owner | W `decision` | Block new admission and record the closure decision. Outstanding obligations can prevent sealing. | [Cut](#cf-cut) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) |
| <a id="cf-seal"></a>`seal` | archive, owner | W `{}` | Freeze the journal at a checked cut. Refuse undrained obligations. | [Cut](#cf-cut) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) |
| <a id="cf-export"></a>`export` | archive, owner | W `cut` | Publish the sealed cut with its handle and inspection evidence. Check bytes before moving them. | [Cut](#cf-cut) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) |
| <a id="cf-status"></a>`status` | archive, owner | R `case`, `cut` | Compare publication and physical state at the requested cut. No receipt makes missing bytes available. | [Cut](#cf-cut) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) |
| <a id="cf-verify"></a>`verify` | archive, owner | W `cut` | Verify the exact published inventory against the sealed cut. Stop on a mismatch. | [Cut](#cf-cut) · [P8](../../conformance/CASEFILE-REVIEW.md#p8) |

### Generation operations 9

Use the destination and source identities from the protected restore protocol. Local preparation, verifier signatures and physical transfer remain operator work.

| Requirement and member | Profile and caller | Operation fields | Required observation or refusal | Check |
| --- | --- | --- | --- | --- |
| <a id="cf-restore-status"></a>`restore-status` | restore, owner | R `case` | Read the installation fence and generation before activation or recovery. | [Generation](#cf-generation) · [P9](../../conformance/CASEFILE-REVIEW.md#p9) |
| <a id="cf-activate"></a>`activate` | restore, owner | W `cut`, `permit`, `private_digest` | Require destination permit, matching cut and private digest. Open the stable case ID again at the active destination. | [Generation](#cf-generation) · [P9](../../conformance/CASEFILE-REVIEW.md#p9) |
| <a id="cf-retire"></a>`retire` | archive, source owner | W `cut`, `destination`, `handle`, `inspection_digest`, `locator`, `permit`, `private_digest`, `scope_id` | Condition retirement on the original publication and verified destination permit. Protect the recorded intent against locator or digest substitution. | [Generation](#cf-generation) · [P9](../../conformance/CASEFILE-REVIEW.md#p9) |

## Future pin

The unpublished draft has separate inventory, grammar and harness considerations. Its admission failure and the native observations have different evidence. Preserve this installation when a published #126 edition appears. Record its public origin, revision, exact manifest, dependency set, fixture identities, harness version and license. Compare its Core pin, mandatory capabilities, field types, aliases, role resolution, retry and optional receipt semantics with this edition. Review each added, removed or changed relation and error before selecting a new consumer profile. Pin the reviewed replacement independently. Reinstall into clean directories. Repeat admission denials, work, hooks, interruption, negative controls and relocated inspection with the same observation rules. Keep external and public counts separate. A new success cannot retroactively change an earlier admission result.
