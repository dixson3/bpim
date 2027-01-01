# Native PostgreSQL provider

For case clients, consult [the schema upgrade and route migration](native-casefile.md#route-selection), the [versioned service contract](specs/casefile-v1.md#cf-discovery) and [the review of protected permissions](casefile-provider-authorization.md). Preserve ordinary scope clients alongside managed cases.

Run `cargo build --locked` from the checkout with Rust 2024. The crate contains the SQL, the Core OpenAPI document from BDP `8d9cab6765af898f67e88cd91fd2e09aa3767eaa`, and its license. The library owns its connection pool. The embedding application owns the Tokio runtime, listener and shutdown signal.

## Install in a dedicated database

Use a fresh PostgreSQL 16 database in a dedicated cluster. The bootstrap command creates cluster-wide login roles and restricts PUBLIC access to the database. Use a private socket (for example `postgresql://bpim_app@localhost/bpim?host=/run/postgresql`) or a TLS endpoint with `sslmode=verify-full` and a trusted root. Configure authentication for the new logins through the database administrator. Bootstrap creates no role passwords. Use private process configuration for credentials.

1. Set `BPIM_DATABASE_URL` to the administrative connection and run `bpim bootstrap` once. The administrator manages role credentials and database access.
2. Connect as `bpim_installer` in the same database and run `bpim install`. The installer serializes changes under an advisory lock. Failure rolls back the full transaction. A repeat checks the schema, function and role grants. An incompatible version requires operator intervention.
3. Switch `BPIM_DATABASE_URL` to `bpim_app`. It has registry and resource read access and a fixed-path provisioning function. The trusted provider authenticates end users and enforces scope access. Keep the database login private to that provider. The storage, import and verification logins have distinct identities reserved for their own operations.

## Embed

`Config` accepts the application database URL, a canonical HTTP(S) origin, a principal-to-token map and a set of human principals. Assign unique ASCII bearer credentials. Keep the advertised origin stable across restarts. An origin includes the scheme, hostname and optional nondefault port. Put an HTTPS terminator in front of the HTTP listener for remote clients.

```rust
use bpim::{Config, Error, Provider, Provision};

async fn example(config: Config, bearer: &str) -> Result<(), Error> {
    let provider = Provider::connect(config).await?;
    let session = provider.authenticate(bearer)?;
    let case = session.provision(Provision {
        key: "intake-42".into(),
        title: "Review release".into(),
    }).await?;
    let scope = provider.scope(&case.address)?;
    let head = session.show(&scope, "casefile", None).await?;
    let pinned = session.show(&scope, "casefile", Some(head.id.rev)).await?;
    assert_eq!(pinned, head);
    provider.close().await;
    Ok(())
}
```

The same principal can retry an identical key and title across transports and restarts. A changed title returns `Error::Conflict`. A different principal has a separate key space. The database commits the receipt, case, scope, first revision and head together. List and open include owner, worker and configured human gate access. An owner can reopen a retired descriptor. Scoped reads hide retired resources. Foreign and unknown objects return `Error::Missing`.

## HTTP and CLI

Set `BPIM_BASE_URL` to the advertised origin, `BPIM_BIND` to a socket address such as `127.0.0.1:8000`, `BPIM_CREDENTIALS` to a JSON object mapping names to tokens and `BPIM_HUMANS` to a JSON array of configured human names (default `[]`). Start `target/debug/bpimd` with the application login. Interrupt it with Ctrl-C for graceful shutdown. An embedding host can use `router(provider.clone())` and supply its own shutdown future. Startup performs read-only checks. `GET /health` is public.

The CLI uses `BPIM_BASE_URL` or `--url` and a bearer credential from `BPIM_TOKEN`. Successful registry and read commands print JSON. For example, run `bpim create --request-id intake-42 --title 'Review release'`, then `bpim list`, `bpim open CASE_ID` or `bpim show CASE_ID casefile --revision REV`.

Use `Client::new` with the service origin and bearer credential. `Client::resolve` checks the optional scope of a local or qualified reference against the opened case. A revision pin selects an exact revision. The client rejects redirects and validates the returned resource identity. Scoped reads provide JSON, a quoted strong ETag, BDP revision and cause, and no-store caching. Core selectors and writes are closed.

## Verify

Run `cargo test --locked`. The external Rust integration test uses rootless Podman with `postgres:16-alpine`. It starts a private network-disabled cluster on a Unix socket, waits for initialization, exercises administrator, installer and runtime boundaries and removes the container and socket directory on drop. A missing image or runtime fails the test. The database is disposable. Its test-only trust authentication is limited to the private socket. Run `cargo package --locked` to compile the packaged source and embedded SQL.

## Native workflows

Run `bpim install` as the installer to upgrade a native registry. The installer verifies each older layout under its installation lock before applying the workflow and archive migrations. The server checks version 5 under the app login. Restart with the same origin, credentials and set of human principals. See [native sealing and archives](native-archive.md) for storage prerequisites, operations and offline checks.

A registered owner can use `Session::workflow` or `Client::workflow` with a case descriptor, operation, request key and JSON argument object. Supply the operation fields shown in the README. The SDK adds the generation. For example, on a case whose worker login is configured as `example-worker`, use the owner token in `BPIM_TOKEN` and the service origin in `BPIM_BASE_URL`.

```sh
printf '%s\n' '{"worker":"example-worker"}' | cargo run --locked --bin bpim -- workflow "$CASE_ID" grant-worker --generation 1 --request-id grant-1
cargo run --locked --bin bpim -- definition-profile "$CASE_ID"
```

Workflow reads include `candidates` and `ready CASE_ID`. Mutations take a case-row lock, refresh visibility, authorize the caller and check the generation and case state before consulting private receipts. A key belongs to a case, generation, principal and operation. Identical local and explicitly local references compare equal. A changed payload conflicts. Keep request keys stable across transport retries. Recovery of an accepted completion under a fresh key requires the same principal, occurrence, attempt, proof and normalized submission. Only the new receipt is written.

Use `claim`, `heartbeat`, `release` and `complete` on the authenticated session or client for typed grants and results. Durations are integer seconds in 1–3600. Claims use the occurrence revision in the ready snapshot. Acquisition credentials are private. The attempt body records immutable inputs, guidance and plan references. New dependencies can block an existing attempt at completion. An approved successor plan stops new dispatch under the prior plan. Outstanding attempts can finish against the frozen plan. An amendment also needs its original active base. The generation, policy and approvers on a proposal are fixed when it is created. An approver must be a configured human outside the worker roster.

### Definition profile

The profile `bpim.workflow-definitions/1` accepts `beads-toml`, `beads-edn`, `pim-process-edn`. The client checks the advertised profile, scope, operations and format or target before posting. Local validation uses `definitions::validate`. Priority and eligibility come from registry resources. Publication pins the original bytes, source identity, SHA-256 digest, graph and provenance. Opening an older edition by exact revision preserves the current head. A managed plan authorizes invocations through its exact `formula_pins`. Each invocation owns a fresh dispatch graph. The process target also pins a reusable template and its own revisioned run. Successful prerequisites enable a join. A failed prerequisite leaves the join blocked.

Use `bpim validate-definition CASE_ID --data-file FILE` for a dry check, or `bpim workflow CASE_ID publish-definition --generation 1 --request-id KEY --data-file FILE` to publish. Both read a JSON object with `name`, `source_id`, `format` and `source`. Omitting the file reads standard input. Keep source and the UTF-8 bindings object within 256 KiB each. The definition endpoints cap the complete request at 6 × 256 KiB + 8192 bytes. The shared rendering budget is 1 MiB. Native process titles remain literal. A missing binding selects a declared default or raises a field-specific validation error.

### Run the examples

For a single self-contained exercise, run `cargo test --locked --test examples -- --nocapture`. It requires Git and rustc in addition to the provider test prerequisites. The harness starts a private service, runs both executables and checks their acknowledgments. For a running service set `BPIM_BASE_URL`. Map distinct tokens to `example-owner`, `example-worker`, and `example-reviewer` and include only the reviewer in `BPIM_HUMANS` for this example. Supply the corresponding values in `BPIM_EXAMPLE_OWNER_TOKEN`, `BPIM_EXAMPLE_WORKER_TOKEN` and `BPIM_EXAMPLE_REVIEWER_TOKEN`. Run `cargo run --locked --example completion`. For the two compilation targets set `BPIM_TOKEN` to the owner credential and run `cargo run --locked --example invocation`.

## Identity, limits and recovery

`bpim bootstrap` needs a cluster administrator. Keep that login and `bpim_installer` out of the HTTP environment. `bpim_app` runs trusted application logic. Isolate `bpim_storage` for verified object recovery, `bpim_importer` for offline installation, and `bpim_verifier` on both databases for comparison. The provider refuses a schema or permission mismatch at startup. Stop new traffic, back up the database and registered objects together, and run `bpim install` under the installer before restarting the service. Preserve the installation identity, storage directory and key. Never expose the administrative connection to the service to bypass an installation error.

The operator supplies distinct bearer tokens and identifies human principals. The elected owner grants worker membership. A worker reads eligible work, claims a pinned occurrence, renews or releases a lease, and completes with the attempt identity and private proof. A configured reviewer exercises a decision only when named by the frozen policy. Preserve those names across restarts. Rotate bearer values independently. To recover a lost response, reconstruct the original request, principal, key and generation. Changed arguments conflict. A worker can recover an accepted submission by its exact attempt proof. After a generation change, rediscover and claim again.

The native client confines bearer credentials to the configured origin. A qualified read must match the opened scope. For a historical read, use `bpim show "$CASE_ID" "$RESOURCE_ID" --scope "$ADDRESS" --revision "$REVISION"`. Route untrusted network traffic through a TLS terminator. Do not expose the local cleartext listener or store secrets in exported evidence.

| Boundary | Enforced limit |
| --- | --- |
| Claim and renewal | 1 to 3,600 seconds, measured after acquiring the case lock |
| Definition nesting | 32 levels |
| Definition source and bindings | 256 KiB each |
| Definition request | 6 × 256 KiB + 8,192 bytes |
| Rendered definition | 1 MiB |
| Blob upload request and decoded object | 6 MiB and 4 MiB |
| Archive profile | 64 MiB per profile |

See [verification evidence](native-evidence.md) for the test targets and [archive custody](native-archive.md) for the key and byte backup procedure.
