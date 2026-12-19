# bpim

`bpim` is a greenfield prototype for managing Casefiles over the Beads Protocol (BDP) with PostgreSQL. A Casefile records how a team resolved one request, such as a GitHub or Jira story. It keeps successive plan revisions, worker attempts, decisions and evidence together. The first runnable milestone provides a client that creates, discovers and reopens authorized Casefiles on one PostgreSQL database. [First milestone](https://github.com/dixson3/bpim/issues/1)

## Design

Each Casefile gets one versioned BDP scope. A registry outside the case scopes maps a stable case ID to its endpoint, lifecycle generation and eventual archive. Workers can discover eligible cases through the registry. The owning scope grants each claim and validates its attempt when the worker submits evidence.

For example, a worker might report a failed integration test against a specific commit. Accepting the result records the evidence and links a plan amendment to the failed attempt. The next worker can see why a fix and a new test were added. At closure, the service seals the scope, exports its durable history with a portable EDN manifest, verifies restoration, and conditionally retires that generation. The registry retains the archive location after the live case data is released.

| Component | Responsibility |
| --- | --- |
| BDP provider on PostgreSQL | Resource and relationship revisions, transactions, claim operations and history transfer. The prototype will test provider support and identify required extensions. |
| bpim client and service package | Case discovery and lifecycle, formula loading, plan and attempt identity, guarded resolution, evidence and portable archives. The client drives the ready/claim loop. The provider enforces case rules inside its write transactions. |
| Momotron | Standard procedures for planning, review, testing, integration and cleanup. It dispatches tools and agents and records their results through the client. |

## Protocol reference

The reference is **`dixson3/bdp`**, the `gastownhall/bdp` fork. The starting revision is `8d9cab6765af898f67e88cd91fd2e09aa3767eaa`. Track package extensions separately from changes to Core and test them against this pin. The design comparison and provider evidence are recorded in the PIM RFC. [BDP fork](https://github.com/dixson3/bdp) · [Pinned specification](https://github.com/dixson3/bdp/tree/8d9cab6765af898f67e88cd91fd2e09aa3767eaa/specs/generated) · [PIM RFC](https://github.com/dixson3/pim/issues/125)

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

The service listens on `127.0.0.1:8000` by default (`BPIM_HOST`, `BPIM_PORT`). Keep `BPIM_BASE_URL` constant across restarts so stored scope addresses remain reachable. Use distinct high-entropy credentials and TLS for remote deployments. Stop the service with Ctrl-C and restart it with the same configuration to retain cases. To discard the local database and its volume, run `scripts/postgres stop`. Set `BPIM_POSTGRES_CONTAINER` to choose the container name for both commands.

### Registry API (bpim extension)

Every registry and scope request takes `Authorization: Bearer <token>`. The service maps tokens to principal names using its own configuration. Each new case is accessible to its creating principal. The JSON registry contract is:

| Method and path | Behavior |
| --- | --- |
| `POST /bpim/v1/casefiles` | Header `Idempotency-Key` (1–200 characters), body `{"title":"..."}` (1–1000 characters, nonblank). Returns the stable case descriptor, including on retry. A changed title with the same principal/key returns 409 `request-conflict`. |
| `GET /bpim/v1/casefiles` | Array of the principal's case descriptors. |
| `GET /bpim/v1/casefiles/{id}` | Open a case by stable ID; inaccessible and unknown IDs both return the same 404 Problem. |

A descriptor has `id`, `address`, `generation` (initially 1), and `state` (`active`). Active is the only implemented lifecycle state. The address is the absolute BDP scope URL. The registry routes are bpim extensions.

### Scoped BDP operation

The implemented subset of Core is `show`: `GET {address}{id}` (scope addresses end in `/`), with JSON representation, optional `?revision=<rev>`, strong `ETag`, and `BDP-Cause`. The initial resource is `casefile` of ad-hoc type `bpim/casefile`, with a body containing the case title. Its opaque revision persists across restart. The local resource ID and resolved revision appear in `id`. For example, using the address returned by `open`:

```sh
curl -H "Authorization: Bearer $BPIM_TOKEN" "${CASE_ADDRESS}casefile"
```

The Python client `Client.show(case, {"scope": case["address"], "id": "casefile"})` accepts a local or matching scope-qualified reference. Foreign references are refused before dereferencing; direct HTTP access checks the registry's owner and active state before reading scoped resources. Unauthorized scope and unknown scope reads have the same 404 RFC 9457 Problem. Selector parameters (`include`, `omit`, `expand`, `select`) return 400 `invalid-parameter`. Unknown revision pins return 404. The service offers JSON only. The implementation is a subset, without Core discovery/capabilities, mutations, projection, change streams, or package operations.

The exact generated Core OpenAPI document from the referenced revision is vendored in `src/bpim/baseline/`, with its upstream license and SHA-256 pin in `pyproject.toml`. `bpim.BDP_REVISION` and the scope response's `BDP-Revision` header identify the baseline. The service is a Python PostgreSQL provider implementing this subset directly; no changes to the upstream TypeScript provider or Core specification are required for this milestone.

### Storage and recovery

`bpim_registry.casefile` contains the authoritative stable ID, owner, address, scope mapping and lifecycle state/generation. `bpim_registry.create_request` retains the authoritative per-principal request identity, original parameters and case mapping. `bpim_scopes.scope` and `bpim_scopes.resource` hold the logical BDP stores and provisioned versioned content, separate from the registry. The resource body and revision are authoritative. PostgreSQL constraints enforce unique mappings and referential integrity; indexes supporting the constraints are rebuildable from these tables. There are no external search indexes or caches.

Provisioning acquires a transaction-scoped PostgreSQL advisory lock keyed by principal and request ID, checks the exact persisted request pair, then creates the scope, resource, registry record and request mapping in one transaction. An exception rolls back every write. The same key in another principal's namespace creates a different case. The service supports a deterministic test fault using `BPIM_FAIL_REQUEST=<request-id>` after inserting the scope and before completing provisioning. Unset the variable and restart to retry.

### Integration test

```sh
uv sync --locked
uv run pytest -q tests/test_integration.py
```

The test starts and cleans up its own Podman PostgreSQL container, runs the installed service and CLI over HTTP, checks the pinned Core `show` wire schema independently of the registry, races first-time creates, verifies scope substitution and isolation, restarts the service, induces and recovers from a partial provisioning failure, and inspects the authoritative PostgreSQL tables.

## Implementation sequence

1. [Provision and discover Casefile scopes](https://github.com/dixson3/bpim/issues/1). Establish persistence, authorization and isolation on PostgreSQL.
2. [Claim work and accept evidence](https://github.com/dixson3/bpim/issues/2). Exercise concurrent claims, handoff, retry and review-driven plan amendment.
3. [Load and instantiate workflow formulas](https://github.com/dixson3/bpim/issues/3). Cover Beads TOML, Beads formulas expressed in EDN and native PIM EDN, with explicit issue-graph and process targets.
4. [Seal, archive, restore and retire a case](https://github.com/dixson3/bpim/issues/4). Verify history, evidence and acknowledgments before releasing live storage.
5. [Run a Momotron story and evaluate compatibility](https://github.com/dixson3/bpim/issues/5). Compare greenfield and existing PIM integration using the same fixture and identify any necessary protocol changes.

## License

[MIT](LICENSE), copyright 2026 James Dixson.
