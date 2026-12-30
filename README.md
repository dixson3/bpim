# bpim

The [native Rust provider](docs/native-provider.md) includes a registry, scoped Core reads, an embeddable session API, a client, `bpim` and `bpimd`. Run `cargo test --locked` with Podman and PostgreSQL 16. The workflow and archive sections below describe the reference implementation during the port.

`bpim` is a greenfield prototype for managing Casefiles over the Beads Protocol (BDP) with PostgreSQL. A Casefile records how a team resolved one request, such as a GitHub or Jira story. It keeps successive plan revisions, worker attempts, decisions and evidence together. The runnable prototype creates, discovers and reopens authorized Casefiles, then supports revision-pinned work, worker claims with durable replay, heartbeat and handoff, exactly-once accepted completion and human-gated plan amendments. [First milestone](https://github.com/dixson3/bpim/issues/1) · [Execution milestone](https://github.com/dixson3/bpim/issues/2)

## Design

Each Casefile gets one versioned BDP scope. A registry outside the case scopes maps a stable case ID to its endpoint, lifecycle generation and eventual archive. Workers can discover eligible cases through the registry. The owning scope grants each claim and validates its attempt when the worker submits evidence.

For example, a worker might report a failed integration test against a specific commit. Accepting the result records the evidence and links a plan amendment to the failed attempt. The next worker can see why a fix and a new test were added. At closure, the service seals the scope, exports its durable history with a portable EDN manifest, verifies restoration, and conditionally retires that generation. The registry retains the archive location after the live case data is released.

| Component | Responsibility |
| --- | --- |
| BDP provider on PostgreSQL | Core resource identity, revision retention, transaction serialization and durable receipt storage for bpim's package operations. |
| bpim client and service package | Case discovery and lifecycle, formula loading, plan and attempt identity, guarded resolution, evidence and portable archives. The client drives the ready/claim loop. The provider enforces case rules inside its write transactions. |
| Momotron | Standard procedures for planning, review, testing, integration and cleanup. It dispatches tools and agents and records their results through the client. |

## Protocol reference

The reference is **`dixson3/bdp`**, the `gastownhall/bdp` fork. The starting revision is `8d9cab6765af898f67e88cd91fd2e09aa3767eaa`. Track package extensions separately from changes to Core and test them against this pin. The design comparison and provider evidence are recorded in the PIM RFC and [Issue 2 provider decision](docs/issue-2-provider.md). [BDP fork](https://github.com/dixson3/bdp) · [Pinned specification](https://github.com/dixson3/bdp/tree/8d9cab6765af898f67e88cd91fd2e09aa3767eaa/specs/generated) · [PIM RFC](https://github.com/dixson3/pim/issues/125)

## Run locally

Install [uv](https://docs.astral.sh/uv/) and Podman. The PostgreSQL helper starts a disposable PostgreSQL 16 container with a randomly assigned loopback port and waits up to 60 seconds for readiness. Its credentials are for local development.

```sh
uv sync --locked
export BPIM_DATABASE_URL=$(scripts/postgres start)
export BPIM_BASE_URL=http://127.0.0.1:8000
export BPIM_CREDENTIALS='{"alice":"alice-local-secret","bob":"bob-local-secret"}'
uv run bpim-service
```

In a second terminal, use the CLI. The token is a server-configured bearer credential, and the request identifier belongs to the authenticated principal.

```sh
export BPIM_BASE_URL=http://127.0.0.1:8000
export BPIM_TOKEN=alice-local-secret
uv run bpim create --request-id story-1 --title 'Alice story'
uv run bpim list
# Substitute the stable id printed by create:
uv run bpim open CASE_ID
uv run bpim show CASE_ID casefile
export BPIM_TOKEN=bob-local-secret
uv run bpim create --request-id story-1 --title 'Bob story'
uv run bpim list
```

The service listens on `127.0.0.1:8000` by default (`BPIM_HOST`, `BPIM_PORT`). Keep `BPIM_BASE_URL` constant across restarts so stored scope addresses remain reachable. Use distinct high-entropy credentials and TLS for remote deployments. Stop the service with Ctrl-C and restart it with the same configuration to retain cases. Schema installation is explicit: `scripts/postgres start` provisions the local roles and runs `bpim-migrate` before returning the runtime DSN. Existing installations must transfer provider-schema ownership to `bpim_migration`, provision the confined `bpim_app` runtime role and the separate `bpim_storage`, `bpim_import` and `bpim_verifier` operator roles, and run `BPIM_MIGRATION_DATABASE_URL=... uv run bpim-migrate` once before service startup. See [Casefile closure and provider cut](docs/issue-4-fence.md), [Portable Casefile archive](docs/issue-4-export.md), [Isolated restore and original-authority replay](docs/issue-4-restore.md), and [Conditional retirement and measured deployment](docs/issue-4-retire.md) for the complete lifecycle, evidence and archive contract. Run the measured local PostgreSQL walkthrough with `uv run --locked python scripts/archive_example.py`. To discard the local database and its volume, run `scripts/postgres stop`. Set `BPIM_POSTGRES_CONTAINER` to choose the container name for both commands.

### Registry API (bpim extension)

Every registry and scope request takes `Authorization: Bearer <token>`. The service maps tokens to principal names using its own configuration. Each new case is accessible to its creating principal, who can grant individual worker principals access to that case. The JSON registry contract is:

| Method and path | Behavior |
| --- | --- |
| `POST /bpim/v1/casefiles` | Header `Idempotency-Key` (1–200 characters), body `{"title":"..."}` (1–1000 characters, nonblank). Returns the stable case descriptor, including on retry. A changed title with the same principal/key returns 409 `request-conflict`. |
| `GET /bpim/v1/casefiles` | Array of case descriptors owned by or granted to the authenticated principal, including case-specific human gate grants. |
| `GET /bpim/v1/casefiles/{id}` | Open a case by stable ID; inaccessible and unknown IDs both return the same 404 Problem. |

A descriptor has `id`, `address`, `generation` (initially 1), and `state` (`active`, `closed`, `sealed`, `replay-only`, or `retired`). The address is the stable absolute BDP scope URL. Closing, sealing and retiring the source retain its generation; activation of an isolated restored copy advances it once. A retired case remains a terminal descriptor for its owner and original factory key. Its old address never resolves to new live data. The registry routes are bpim extensions.

### Scoped BDP operation

The implemented subset of Core is `show`: `GET {address}{id}` (scope addresses end in `/`), with JSON representation, optional `?revision=<rev>`, strong `ETag`, and `BDP-Cause`. The initial resource is `casefile` of ad-hoc type `bpim/casefile`, with a body containing the case title. Its opaque revision persists across restart. The local resource ID and resolved revision appear in `id`. For example, using the address returned by `open`:

```sh
curl -H "Authorization: Bearer $BPIM_TOKEN" "${CASE_ADDRESS}casefile"
```

The Python client `Client.show(case, {"scope": case["address"], "id": "casefile"})` accepts a local or matching scope-qualified reference. Foreign references are refused before dereferencing. Direct HTTP access checks the registry's lifecycle state and owner, worker or configured human gate membership before reading scoped resources. Authorized closed, sealed and replay-only reads retain exact historical pins. Retired and inaccessible scoped resources return the same missing response. Unauthorized scope and unknown scope reads have the same 404 RFC 9457 Problem. Selector parameters (`include`, `omit`, `expand`, `select`) return 400 `invalid-parameter`. Unknown revision pins return 404. The service offers JSON only. The implemented Core subset is `show`; workflow mutations use the specific bpim package operations below. Core discovery, capabilities, mutations, batch, arbitrary call, projection and change streams are unsupported.

The exact generated Core OpenAPI document from the referenced revision is vendored in `src/bpim/baseline/`, with its upstream license and SHA-256 pin in `pyproject.toml`. `bpim.BDP_REVISION` and the scope response's `BDP-Revision` header identify the baseline. The service is a Python PostgreSQL provider implementing this subset directly; no changes to the upstream TypeScript provider or Core specification are required for this milestone.

### Workflow API (bpim extension)

Owners configure work and grant workers from the server's configured principal names. Each owner operation is scoped to a single case. Worker membership grants read access and permission to use worker operations for that case. Workers can independently authenticate and race for the same ready occurrence.

| Read endpoint | Response |
| --- | --- |
| `GET /bpim/v1/candidates` | Array of `{ "case": descriptor, "ready": [occurrence revision refs] }` for granted cases with eligible work. |
| `GET /bpim/v1/casefiles/{id}/ready` | The same structure for a particular granted case, including an empty ready array when there is no eligible work. |

Every write below is `POST /bpim/v1/casefiles/{id}/workflow/{operation}` with an `Idempotency-Key` header (1–200 characters). Include `generation` from the observed case descriptor in the JSON body along with the operation arguments. A pin is `{"id":"resource-id","rev":"revision"}` and may include a `scope` equal to the case address. Setup resource IDs start with an ASCII letter or digit, followed by up to 199 letters, digits, dots, underscores or hyphens. Generated attempt and dependency resource IDs use `attempt/` and `dependency/` prefixes.

| Operation | Role | Arguments in addition to `generation` | Result |
| --- | --- | --- | --- |
| `grant-worker` | Owner | `worker` (configured principal name) | Worker name |
| `put-revision` | Owner | `id`, `kind` (`plan`, `input`, `guidance`), `body` (JSON object) | New revision pin |
| `create-occurrence` | Owner | `id`, `plan` (pin), `inputs` (array of pins), `guidance` (array of pins) | Occurrence revision pin |
| `add-dependency` | Owner | `dependent`, `prerequisite` (local occurrence IDs) | Dependency revision pin; dependent's current revision links to this edge |
| `claim` | Worker | `occurrence` (current candidate pin), `duration_seconds` (integer 1–3600) | `attempt` (pin), `token`, `deadline` (ISO 8601) |
| `heartbeat` | Worker | `occurrence_id`, `attempt_id`, `token`, `duration_seconds` (integer 1–3600) | `attempt_id`, extended `deadline` (ISO 8601) |
| `release` | Worker | `occurrence_id`, `attempt_id`, `token` | `attempt_id`, `released: true` |
| `complete` | Worker | `occurrence_id`, `attempt_id`, `token`, `submission` (see below) | `outcome`, `occurrence`, `evidence`, `proposal`, `active`, `decision` pins (the last three may be null) |
| `configure-policy` | Owner | `gates` (gate name to `{required: bool, approvers: [principal]}`), `plan_gate` (gate name), `legacy_base` (plan pin or null) | `policy`, `active` pins |
| `propose-plan` | Owner | `base` (active-state pin), `plan` (draft plan pin) | `proposal`, `active`, `decision` pins (decision is null when pending) |
| `decide-plan` | Designated human | `proposal` (pending proposal pin), `base` (expected active-state pin), `decision` (`approve` or `reject`) | `proposal`, `active`, `decision` pins |
| `close` | Owner | `scope_id`, `decision` (bounded string) | Closed descriptor at the same generation |
| `register-blob` | Owner | `digest` (SHA-256), `length`, `base64` | Case-local typed evidence reference |
| `tombstone` | Owner | `id`, `expected_head` | Retired input head pin, historical pin retained |
| `seal` | Owner | `scope_id` | Sealed descriptor with final journal cut and admitted profile bounds |
| `activate` | Owner of isolated restored copy | `scope_id`, `private_digest` | Active descriptor at g+1, with zero live leases initially |

An open occurrence is ready when all its prerequisites completed successfully, its plan is active in a policy-managed case, and no live acquisition exists for the active generation. Failed prerequisites keep dependents blocked. Pending and rejected obligations are ineligible for claims. A claim rechecks readiness under a case lock and records a unique attempt with exact pins. Heartbeat adds the requested duration to a live deadline using the PostgreSQL clock to verify liveness. Release allows immediate handoff with a fresh claim. Expiry also permits a fresh acquisition. A new claim always receives a new attempt identity and token.

Keep the original key, generation and arguments until the acknowledgment has been received and recorded. While active, retrying an identical successful request with the same key returns its retained original result, including after restart or lease expiry. An isolated replay-only copy permits original authorized exact-key recovery at its original generation. Sealed and retired sources refuse private workflow replay. Use a new key for a new acquisition or extension. Changed arguments conflict (`request-conflict`); obsolete generations are refused before receipt lookup (`stale-generation`). Ineligible claims return `not-ready`, fresh heartbeat/release requests for expired or replaced acquisitions return `stale-acquisition`, and insufficient case permissions return 403 or 404 as appropriate. Claim tokens are private credentials. Store claim acknowledgments securely and prevent tokens from appearing in logs, shared resources or evidence.

#### Completion and plan decisions

A completion `submission` contains `verdict` (`passed` or `failed`), `commit` (full lowercase Git SHA-1 or SHA-256), `evidence` (JSON object containing the deciding observation, such as command, exit code and captured output), `refs` (array of prepared, local immutable input, guidance or evidence pins) and `amendment` (null or `{plan: draft_plan_pin, fix: occurrence_id, retest: occurrence_id}`). The provider accepts at most one completion per attempt. The original worker can recover the exact acknowledgment with the original or a fresh request key while the generation permits ordinary completion, even after the lease expires or the service restarts. Changed normalized submission data under a fresh key returns `submission-conflict`. Wrong or replaced acquisition proof returns `stale-acquisition`. A first acceptance checks the current lease and dependencies using the database clock under the case lock. Failed outcomes close the occurrence as `failed` and successful outcomes close it as `completed`. The resulting evidence contains the exact attempt revision, verdict and commit.

Configure `BPIM_HUMANS` as a JSON array of principal names already in `BPIM_CREDENTIALS`. For cases requiring plan approval, call `configure-policy` before dispatching any work. It creates a versioned `workflow/active-plan` resource with a null plan initially. `put-revision` stages draft plans, and `propose-plan` binds one draft to the exact expected active-state pin. `create-occurrence` and `claim` enforce that pin's active plan, while already acquired attempts retain their frozen dispatch. Legacy cases can continue milestone-1 setup and completion. To adopt managed policy for an existing case, supply a `legacy_base` that was already enabled by an occurrence, or null for an empty active plan. Policy adoption is permanent. Policy updates supply null `legacy_base`, preserve the active state and are refused while a proposal on the current base is pending.

Each proposal freezes the policy revision and selected gate. A required gate can be decided only by an authenticated, server-configured human explicitly designated for that gate who has no worker membership in the case. A gate grant provides scoped reading and decision authority. Worker and owner privileges require their respective grants. For an ungated policy (`required: false`), proposal creation atomically records the policy-based approval and activates the revision. For a required gate, an explicit human approval activates the exact pending proposal against its expected base. Rejection retains the previous active revision. The original authorized decision key recovers the acknowledgment even after activation changes the base. A fresh decision on a superseded base returns `stale-base`.

A failed completion with an amendment pins the evidence and original dispatch to a proposal, and reserves the requested fix and retest occurrences in the same transaction. The attempt must have been dispatched under the proposal's current active-state revision. Approval enables the two obligations once, with a dependency from retest to a successful fix. A failed fix keeps retest blocked. The retest dispatch includes `fix_outcome` and `expected_commit` from the accepted fix outcome, and a passing retest against another commit returns `commit-mismatch`. Every historical outcome, decision, evidence, dispatch, proposal and plan revision remains accessible via authorized `show` until source retirement. Retirement preserves the exact verified archive for later isolated restore.

### Archive lifecycle (bpim extension)

Closing removes a case from dispatch, preserves already granted live ordinary completion and owner evidence registration while draining, and records the logical decision. Sealing fences every scoped writer and records the final committed journal cut C. The authenticated owner can then export and independently verify the paired public inspection and protected resumable profiles. Retirement requires both profile integrity and a successful independent isolated restore proof for the exact case/scope/g/C and archive digests. The provider reopens the immutable locator before recording intent and again before the one-case database purge. Physical source objects are reclaimed only after that purge commits; the archive and terminal registry remain durable.

| Method and path | Owner operation |
| --- | --- |
| `POST /bpim/v1/casefiles/{id}/archive/export` | Publish the sealed cut's paired profiles |
| `POST /bpim/v1/casefiles/{id}/archive/status` | Read exact cut-bound catalog status, including terminal cleanup |
| `POST /bpim/v1/casefiles/{id}/archive/verify` | Reopen and authenticate the paired immutable bytes |
| `POST /bpim/v1/casefiles/{id}/archive/retire` | Keyed conditional purge with exact verified locator, handle and both digests |
| `GET /bpim/v1/casefiles/{id}/restore` | Read an isolated copy's restore provenance |

Archive requests bind stable scope identity, generation and cut; verification additionally binds the server-generated cut handle and both digests. Retirement includes the immutable locator and `Idempotency-Key`. Other scopes cannot reuse that handle. A worker, gate-only human or outsider cannot invoke these owner controls. Offline `bpim inspect DIRECTORY --expected-digest SHA256` verifies the distributable inspection package alone. A storage/import operator protects the key and performs the separate resumable restore and source-round-trip verification via `bpim restore` and `bpim verify-restore`. No bearer acquisition tokens, private arguments/results or account configuration are present in inspection files.

Candidate and ready results are rebuildable advisory views over durable plan, occurrence, dependency and lease state. Case/scope identity, original revision pins and heads, generation, cut, ordered frames, receipts and accepted completion proofs, archive locator/digests and verifier/retirement state are durable. The [retirement report](docs/issue-4-retire.md) records the PostgreSQL 16 measurements, complete purge inventory, upstream capability comparison, and known history/import limits.

### Repeatable public-client example

Start the service with three separate local credentials and a configured human.

```sh
export BPIM_CREDENTIALS='{"example-owner":"owner-local","example-worker":"worker-local","example-reviewer":"reviewer-local"}'
export BPIM_HUMANS='["example-reviewer"]'
uv run --locked bpim-service
```

From a second terminal with the same base URL, run:

```sh
export BPIM_EXAMPLE_OWNER_TOKEN=owner-local
export BPIM_EXAMPLE_WORKER_TOKEN=worker-local
export BPIM_EXAMPLE_REVIEWER_TOKEN=reviewer-local
uv run --locked python scripts/completion_example.py
```

The example creates a temporary Git fixture, runs a deliberately failing integration command at the first commit, records the result, obtains human approval, commits a fix and runs a passing integration command at the new commit. It verifies the fresh-key completion replay, the fix/retest ordering and the immutable evidence, then prints the case and evidence references without acquisition tokens. Each run creates its own case.

#### Python client example

```python
from bpim.client import Client

# Configure the owner's and worker's individual bearer credentials on the service.
with Client(base_url, owner_token) as owner, Client(base_url, worker_token) as worker:
    case = owner.create("story-2", "Verify the integration")
    owner.grant_worker(case, "grant-bob", "bob")
    plan = owner.put_revision(case, "plan-1", "plan", "plan", {"goal": "verify"})
    inputs = owner.put_revision(case, "input-1", "input", "input", {"commit": "abc123"})
    guidance = owner.put_revision(case, "guide-1", "guide", "guidance", {"run": "pytest"})
    owner.create_occurrence(case, "work-1", "verify", plan, [inputs], [guidance])

    candidate = worker.candidates()[0]
    observed_case = candidate["case"]
    task = candidate["ready"][0]
    grant = worker.claim(observed_case, "claim-1", task, 60)
    snapshot = worker.show(observed_case, grant["attempt"])["body"]
    pinned_plan = worker.show(observed_case, snapshot["plan"])
    worker.heartbeat(observed_case, "beat-1", task["id"], grant, 30)
    worker.release(observed_case, "release-1", task["id"], grant)
```

The CLI offers `candidates`, `ready CASE_ID` and `workflow CASE_ID OPERATION --generation GENERATION --request-id KEY`. Pass operation arguments as JSON through standard input or `--data-file`. For example, using the owner credential and the generation obtained from `open`:

```sh
printf '%s\n' '{"worker":"bob"}' | uv run bpim workflow CASE_ID grant-worker --generation 1 --request-id grant-bob
printf '%s\n' '{"id":"plan","kind":"plan","body":{"goal":"verify"}}' | uv run bpim workflow CASE_ID put-revision --generation 1 --request-id plan-1
```

Use the returned revision pin in `create-occurrence`. With the worker credential, use `uv run bpim candidates` or `uv run bpim ready CASE_ID` to obtain the observed generation and occurrence pin. Send claim, heartbeat and release arguments through standard input or a protected file to keep the fencing token out of command-line arguments. Protect the CLI's claim acknowledgment output.

### Storage and recovery

`bpim_registry.casefile` contains the authoritative stable ID, owner, address, scope mapping and lifecycle state/generation. `bpim_registry.create_request` retains the authoritative per-principal request identity, original parameters and case mapping. `bpim_registry.worker` records case-local worker grants. `bpim_scopes.scope`, `bpim_scopes.resource` and `bpim_scopes.resource_revision` hold logical BDP stores, current resource pointers and immutable revision history. Initialization copies original #1 rows into revision history. The private `bpim_scopes.lease` table contains current acquisition information and token hashes, `bpim_scopes.completion` retains the normalized submission, hashed acquisition proof and original acknowledgment uniquely by scope, generation and attempt, while `bpim_registry.workflow_request` retains authorized operation identities, arguments and results. PostgreSQL constraints enforce unique mappings and referential integrity. There are no external search indexes or caches.

Provisioning acquires a transaction-scoped PostgreSQL advisory lock keyed by principal and request ID, checks the exact persisted request pair, then creates the scope, resource, registry record and request mapping in one transaction. An exception rolls back every write. The same key in another principal's namespace creates a different case. The service supports a deterministic test fault using `BPIM_FAIL_REQUEST=<request-id>` after inserting the scope and before completing provisioning. Unset the variable and restart to retry.

Workflow mutations serialize at the case row, recheck authorization and generation, and commit effects and receipts together. The service also supports the same deterministic failure key after inserting a workflow effect and receipt and before committing. See the [provider decision](docs/issue-2-provider.md) for the protocol evidence, concurrency model and design of completion and human-gated amendments.

### Workflow formulas

Publish Beads TOML, its supported EDN encoding, or a native PIM process from the supported linear subset. Use the returned revision pin to instantiate an issue graph or a reusable process with independent runs. The public example exercises both targets. [Publication and fixtures](docs/issue-3-definitions.md) · [Invocation and example](docs/issue-3-instances.md#public-example)

### Integration tests

```sh
uv sync --locked
uv run --locked pytest
pyright src/bpim tests scripts/completion_example.py scripts/invocation_example.py
ruff check src/bpim tests scripts/completion_example.py scripts/invocation_example.py
```

The tests start and clean up rootless Podman PostgreSQL containers and run the real service, clients and CLI over HTTP. They verify the #1 Core wire schema and factory lifecycle, worker isolation, race competing claims, check dependencies and historical resource pins, exercise the live lease and handoff, recover lost responses across restarts, fence old generations, and use PostgreSQL to observe a heartbeat waiting on a case lock until after expiry. They also verify migration of a persisted #1 case, rollback before commit and closure of unsupported write routes.

## Implementation sequence

1. [Provision and discover Casefile scopes](https://github.com/dixson3/bpim/issues/1). Establish persistence, authorization and isolation on PostgreSQL.
2. [Claim work and accept evidence](https://github.com/dixson3/bpim/issues/2). Exercise concurrent claims, handoff, retry and review-driven plan amendment.
3. [Load and instantiate workflow formulas](https://github.com/dixson3/bpim/issues/3). Cover Beads TOML, Beads formulas expressed in EDN and native PIM EDN, with explicit issue-graph and process targets.
4. [Seal, archive, restore and retire a case](https://github.com/dixson3/bpim/issues/4). Verify history, evidence and acknowledgments before releasing live storage.
5. [Run a Momotron story and evaluate compatibility](https://github.com/dixson3/bpim/issues/5). Compare greenfield and existing PIM integration using the same fixture and identify any necessary protocol changes.

## License

[MIT](LICENSE), copyright 2026 James Dixson.
