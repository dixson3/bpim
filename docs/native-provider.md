# Native PostgreSQL provider

Run `cargo build --locked` from the checkout with Rust 2024. The crate contains the SQL, the Core OpenAPI document from BDP `8d9cab6765af898f67e88cd91fd2e09aa3767eaa`, and its license. The library owns its connection pool. The embedding application owns the Tokio runtime, listener and shutdown signal.

## Install in a dedicated database

Use a fresh PostgreSQL 16 database in a dedicated cluster. The bootstrap command creates cluster-wide login roles and restricts PUBLIC access to the database. Use a private socket (for example `postgresql://bpim_app@localhost/bpim?host=/run/postgresql`) or a TLS endpoint with `sslmode=verify-full` and a trusted root. Configure authentication for the new logins through the database administrator. Bootstrap creates no role passwords. Use private process configuration for credentials.

1. Set `BPIM_DATABASE_URL` to the administrative connection and run `target/debug/bpim bootstrap` once. The administrator manages role credentials and database access.
2. Connect as `bpim_installer` in the same database and run `target/debug/bpim install`. The installer serializes changes under an advisory lock. Failure rolls back the full transaction. A repeat checks the schema, function and role grants. An incompatible version requires operator intervention.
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

The CLI uses `BPIM_BASE_URL` or `--url` and a bearer credential from `BPIM_TOKEN`. Successful registry and read commands print JSON. For example, run `target/debug/bpim create --request-id intake-42 --title 'Review release'`, then `target/debug/bpim list`, `target/debug/bpim open CASE_ID` or `target/debug/bpim show CASE_ID casefile --revision REV`.

Use `Client::new` with the service origin and bearer credential. `Client::resolve` checks the optional scope of a local or qualified reference against the opened case. A revision pin selects an exact revision. The client rejects redirects and validates the returned resource identity. Scoped reads provide JSON, a quoted strong ETag, BDP revision and cause, and no-store caching. Core selectors and writes are closed.

## Verify

Run `cargo test --locked`. The external Rust integration test uses rootless Podman with `postgres:16-alpine`. It starts a private network-disabled cluster on a Unix socket, waits for initialization, exercises administrator, installer and runtime boundaries and removes the container and socket directory on drop. A missing image or runtime fails the test. The database is disposable. Its test-only trust authentication is limited to the private socket. Run `cargo package --locked` to compile the packaged source and embedded SQL.
