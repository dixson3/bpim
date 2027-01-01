# bpim

`bpim` is a Rust casefile provider backed by PostgreSQL 16. An application can embed the provider directly, serve it through `bpimd`, or use the authenticated `Client` and `bpim` command line. A case owns a stable identity and resource scope. Its revisions, workflow receipts and registered bytes can be sealed, exported, restored to an isolated provider and compared before source retirement.

## Build and install

Use a Unix host with a Rust 2024 toolchain, Cargo, a native linker and PostgreSQL 16. From the checkout run

```sh
cargo build --release --locked --workspace
cargo install --path . --locked --root "$HOME/.local/bpim"
export PATH="$HOME/.local/bpim/bin:$PATH"
bpim --help
```

For a disposable local installation, use rootless Podman and `postgres:16-alpine`. The helper starts PostgreSQL with a private Unix socket and installs the schema. It trusts the local socket user, who can exercise all database roles. Use a dedicated database and separate credentials for deployed systems.

```sh
export BPIM_DATABASE_URL=$(scripts/postgres start)
export BPIM_BIND=127.0.0.1:8000 BPIM_BASE_URL=http://127.0.0.1:8000
export BPIM_CREDENTIALS='{"owner":"demo-owner-key","worker":"demo-worker-key","reviewer":"demo-reviewer-key"}'
export BPIM_HUMANS='["reviewer"]'
bpimd
```

From another terminal with the installed binaries on `PATH` run

```sh
export BPIM_BASE_URL=http://127.0.0.1:8000 BPIM_TOKEN=demo-owner-key
bpim create --request-id intake --title 'Review release'
bpim list
# Set CASE_ID to the id from create.
bpim open "$CASE_ID"
printf '%s\n' '{"worker":"worker"}' | bpim workflow "$CASE_ID" grant-worker --generation 1 --request-id access
bpim ready "$CASE_ID"
```

Stop `bpimd` with Ctrl-C. `scripts/postgres stop` deletes that disposable database and its volumes. Keep bearer tokens and operator DSNs in protected process configuration. Avoid shell tracing. JSON data goes on stdin or through `--data-file`, and successful read and workflow results go to stdout. Usage errors exit 2. Rejected operations and connection failures exit 1. Reuse the original request key and body when a reply is lost.

## Ordinary BDP scopes

Run the existing installer with the installer credentials before starting the upgraded daemon. It creates the separate `bpim_wire` schema in the installation transaction. Keep the same advertised origin across restarts. Startup checks the stored addresses, table layout, permissions and commit functions. Use the ordinary application login for serving. Back up the whole PostgreSQL database to preserve ordinary scopes, their revision history and replay receipts. The case archive covers case data only.

With the service running, set `BPIM_BASE_URL` and `BPIM_TOKEN` for a configured human. The default policy grants access to the creator. To add existing principals at allocation, pass a JSON file with their names.

```sh
bpim create-scope --request-id first-project
bpim create-scope --request-id shared-project --policy policy.json
```

For example, `{"readers":["observer"],"writers":["editor"]}` grants observer read access and editor read/write access. Reuse the same key and policy as the same human to recover the address. Changing the policy for an existing key returns a conflict. The native API is `POST /bpim/v1/scopes` with `{"key":"first-project","policy":{}}`. The reply contains `scope` and the canonical `address`. Fetch that address and its `sys/capabilities` resource anonymously. Send the configured bearer credential on protected requests to the configured origin.

A policy can disable mutations with `read_only`, enable point-read selectors with `selectors`, or disable proposed IDs and write guards with `restricted`. IDs are permanent. Create replay keys persist per scope, principal and operation for the life of the scope. The scope stores durable generic records. Case workflow commands and grants apply to the native case authority.

## Read and move ordinary scope history

Set `base` to the canonical ordinary address above, with the final slash. The optional positive `snapshots` allocation setting bounds active page cuts per caller (default 256). The optional positive `retention` bounds the visible event tail in number of resource effects. Unset retention keeps the complete feed. Set `current_only` to refuse history restore. The service keeps immutable revisions for pinned reads, including after retirement.

```sh
curl --fail-with-body -H "Authorization: Bearer $BPIM_TOKEN" "${base}-/enumerate?limit=25"
curl --fail-with-body -H "Authorization: Bearer $BPIM_TOKEN" "${base}-/export?revisions=true" -o history.jsonl
curl --fail-with-body -H "Authorization: Bearer $BPIM_TOKEN" -H 'Content-Type: application/jsonl' \
  --data-binary @history.jsonl "${destination}-/import?strategy=history-restore"
```

Use an independent writable ordinary address for `destination`. Inspect the returned results and conflict tallies even on HTTP 200. An unfiltered export without `revisions` carries live durable heads. Resume a cut export with the returned `BDP-Cursor` as `after` until the count frame arrives. To catch up after that backup, pass its opening `changeOrdinal` as `after` to `-/changes`. For pages and recovery examples see the [history and transfer guide](docs/native-history.md).

## Operations in ordinary scopes

Follow [the call guide](docs/native-calls.md) to reflect the installed catalog, query issues, claim work and retry an unsafe call. The independent HTTP scenario and the protected lifecycle probes are described in [call evidence](conformance/CALLS.md).

## Casefile registry and exact reads

For an existing caller, [choose the native route or the installed member](docs/native-casefile.md#route-selection) before changing transports. To check a new client, start with [the v1 contract and examples](docs/specs/casefile-v1.md), [the Casefile decision](docs/adr/0001-casefile-bdp.md) and [the issue 7 evidence review](conformance/CASEFILE-REVIEW.md#reverse-lookup). These are repository references. The review identifies an open permission witness and keeps the issue 6 result separate.

Use `Client::casefile()` at the configured provider origin or `Client::casefile_from_scope()` with an existing scope address. The negotiated client exposes provisioning, visible cases, worker discovery and current or pinned reads. See the [Casefile 1.0.0 catalog and native migration inventory](docs/native-casefile.md) for the service link, operation paths, schemas and replay rules.

## Operating guide

- [Install, embed, authenticate and run the workflow examples](docs/native-provider.md)
- [Seal, inspect, verify and repair](docs/native-archive.md)
- [Import, prove equality, replay and activate](docs/issue-4-restore.md)
- [Retire the source, resume cleanup and measure two imports](docs/issue-4-retire.md)
- [Operation and safety evidence](docs/native-evidence.md)

`cargo test --locked --test examples -- --nocapture` runs the completion and invocation examples with isolated credentials and PostgreSQL. `cargo test --locked --test distribution external_archive_consumer -- --nocapture` runs the measured archive example on three new installations. Each run uses disposable credentials, directories and databases. Keep the production key in a separate protected location from the archive.

## Release check

Run `scripts/check` from a clean checkout with Rustfmt, Clippy, Git, Bash, tar, rootless Podman, the test image and Cargo dependencies available. It checks the locked workspace, packages the distribution, installs the binaries under a temporary prefix and compiles an independent Rust consumer against the extracted crate. It runs the installed programs outside the checkout with an empty executable search directory. Failed checks and leftover test containers fail the command. The check reports elapsed times and byte counts on stdout.

The [paired installation assessment](conformance/results/issue-6/INSTALLED.md) applies to the tested Issue 6 source and declared scopes. Follow [the qualification procedure](conformance/QUALIFICATION.md) and run `scripts/check --qualification` twice from clean inputs. **Both [supplementary clients](conformance/results/issue-6/INSTALLED.md#required-supplementary-installation-checks) must also pass before and after restart** on a fresh writable scope provisioned with selectors enabled. Repeat those checks for any merge candidate. The earlier [withheld review](conformance/results/issue-6/RELEASE.md) retains its original verdict.

## Protocol and license

The vendored [Core OpenAPI document](src/bpim/baseline/core.openapi.json) and [upstream license](src/bpim/baseline/LICENSE) accompany the crate. Case discovery, workflow, archive and operator operations are provider extensions. Historical design reports and the earlier implementation remain in the repository history. Copyright James Dixson. Distributed under the [MIT license](LICENSE).
