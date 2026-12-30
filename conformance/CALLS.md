# Issue 6 call checks and boundary evidence

The subject is the ordinary PostgreSQL provider at the pinned Core 0.2 HTTP binding. See [the operator contract](../docs/native-calls.md), [evidence locators](calls.tsv), [scope authority](RESOURCES.md) and [history evidence](HISTORY.md). The call member is exposed only for provisioned ordinary scopes. The catalog omits unsupported write operations on the read-only profile. `tests/calls/client.rs` uses HTTP and general JSON values. Its only inputs are ordinary scope URLs and credentials. The parent test starts the installed daemon and restarts it between the two public phases. SQL and archive controls live in separate test setup and observation code.

## Reproduction

Use a fresh working tree with the pinned checkout, private PostgreSQL 16 harness and required Rust toolchain. Keep build and temporary files in this worktree. The fixture creates new scopes with independent origins, credentials and policies. No private database or user daemon is required.

```sh
mkdir -p .h/tmp
export TMPDIR="$PWD/.h/tmp" CARGO_TARGET_DIR="$PWD/.h/t"
cargo test --locked --test resources calls:: -- --test-threads=1
cargo test --locked --test restore protected:: -- --test-threads=1
cargo test --locked --all-features -- --test-threads=1
conformance/run --controls
conformance/run
```

`conformance/run` replaces the local observation files. Inspect `.h/results.json` and `.h/states.tsv` immediately after the whole run. `conformance/run --controls` exercises registration and both live denial controls. A kit, probe or native test belongs to its own evidence class. The locator table associates a check with a matrix row for review. It never updates the authoritative states. Rows that mention several checks indicate which client steps to inspect.

## Native observations

The locked serial run passed 71 tests. Its single ignored target is the separate conformance binary, exercised through the full script below. The resources binary passed 17 tests and restore passed 13. Formatting, strict all-target/all-feature Clippy and the release build passed. The offline package list includes both operation modules, all three test modules and the client guide. The upstream conformance binary remains outside the published crate.

The independent test `calls::ordinary_http_lifecycle_and_recovery` in the resources binary passed. It exercises the following behavior through the public listener.

| Client helper | Wire observations |
| --- | --- |
| `discovery` | Discovery links, call and resource capability claims, show of members, body equality with reflection, conditional 304, refusal of intrinsic revision pins and histories, absence of omitted paths and a batch capability |
| `lifecycle` | A dropped 201 and replay with identical and different proposals, keys, direct ordinary issue and relationship writes, guard failure, exact historical read and revisions, snapshot isolation under a later write, bad and actor-mismatched cursors, refused delete and committed cascade |
| `rejection` | Hidden and read principals, non-object and duplicate arguments including Unicode escapes, media errors, bogus handlers and declarations, array and invented batch routes, and a late missing batch member with no feed change |
| `stored_contract` | Typed stored data, omitted and nullable arguments, unknown and nested invalid values, forged channel basis, parent correlation, stored claim with exact reflected signature, preflight rejection before effects, local operation pin in the feed and erased binding |
| `issue_transitions` | Blocking edge, deferred work, parent close refusal, successful close and reopen, multi-target failure with a valid first row, duplicate references, concurrent same-key requests, authenticated assignment and stale pins |
| `streaming` | JSON and JSON Lines against the same selection. Compare actual elements, explicit byte count, final record without LF, terminal call ID and absence of a transaction or feed effects on safe calls |
| `calls` | Two-issue assignment, dropped reply, equal retry, changed-input refusal, resource changes and settlement in one correlated frame, unchanged heads on 409, independent competing claimants, close and reopen, and dispatched fault |
| `transfer` and `recover` | Current and revision export, independent destination, lost restore result, ordinal deduplication on equal and changed data, policy mismatch, multi-record current ingestion and replay after process restart. Recheck create and unsafe call replies plus the source feed against the pre-restart state |

A lost reply here means the consumer discards an accepted response before decoding the body. The daemon is then restarted against the same database. The recovery assertions test durable effects. They cannot infer the outcome of a disconnected stream from individual lines. The streaming offer is finite JSON Lines for query. The safe query can be run again. Existing history tests cover interrupted import, scope-bound continuation, pagination and the retained-tail refusal paths.

## Protected lifecycle oracle

`tests/restore.rs` includes `tests/calls/protected.rs`. Both `protected::active_case_and_live_lease_remain_native` and `protected::sealed_replay_only_and_retired_remain_native` passed. The first setup grants a worker and obtains a real lease. It completes the leased task through the authorized native transition after the probes. The second uses the existing verified archive fixtures, a new destination database and a separate loopback listener. It observes sealed, replay-only and retired states, uses the native cross-installation verifier, and permits retirement only with the legitimate proof.

`exercise` provisions a neighboring ordinary scope. Its test-only database connection records ordered digests of the complete protected table contents before the attacks and after reopening the provider through another pool. These cover historical and current resources, journals, private receipts, leases, grants, verification data and retirement state. The ordinary ledger count must also match before the positive controls. The fresh connection checks a real revision against the outsider and the authorized owner, including the final retired refusal. The replay-only provider must reacquire its archive binding before authentication.

| Probe | Observed boundary |
| --- | --- |
| `matrix` at each protected scope | Anonymous, wrong credential, authenticated foreigner, owner, worker and human credentials. PUT, PATCH, DELETE, guarded or cascading targets, create, operation definitions, package and stored calls, invented multi/batch verbs, array and nested actions, encoded paths, query, reflection, revisions, enumeration, feed, current and revision export, current/history import and repeated transfer keys all exercise refusal or permitted discovery. Hidden reads compare an existing key and an absent neighbor. The response oracle checks protected content markers and pin material. |
| `matrix` and `control` in ordinary storage | Reserved package roots, encoded variants, authority and type shadows, qualified issue targets, mixed effects, fake executable definitions and remote aliases. Foreign data cannot install a handler. The import fixture mixes a valid first record and an invalid operation and checks both are absent. A local cascade can remove an ordinary relation with a foreign endpoint. It cannot mutate the remote scope. Ordinary reads, changes, history and export remain usable. |
| `snapshot` | Compare every protected table in a disposable installation, with an independent query for the ordinary ledger. Only the fixture uses native state APIs, archive management and SQL. The HTTP client has no such handles. |

## Live upstream evidence and release handoff

The complete run registered 72 candidate cases, five unverified cases and one static check. All 62 applicable read-write obligations passed, including `core.rev.intrinsic`. Ten reported inapplicability. The ordinary operation representations now share the intrinsic validation rule with capabilities. A revision parameter or revisions route returns 400, and the current validator on `If-None-Match` returns 304. The read-only run reported 25 passes, eight inapplicable and required `core.restart` unrun. The full command exited nonzero. The verifier left 3,292 of 3,371 inventory entries open under its credit policy. These observations do not qualify the provider for release.

Read-only sorting now reaches the actual query and HTTP sort comparison. The checker exercises query, JSON Lines, limits, refusal and the unsupported traversal path. The current release adapter supplies a URL and token. It does not supply the pinned checker's `target.restart` callback. The release worker owns that adapter and the qualification rerun. Keep the original case and its status until the kit itself invokes a real daemon restart. `tests/calls/mod.rs` independently kills and starts the service and checks durable replies across restart. No kit code, adapter, denominator, pinned input or baseline was modified for this handoff.

Reflection, named argument and basic dispatch observations are distinct from application effects. The live gate writes small stored operation fixtures, including the bare revision witness. The standard library reflection and query handlers use the running service catalog and inventory. The ready, claim, unclaim, close and reopen checks read and mutate actual issue records. The multi-issue assignment is a provider extension. The ordinary scope API exposes no general batch, remote execution, privileged workflow pack or arbitrary uploaded implementation. Graph traversal, projected query and the other issue commands are outside this installed subset.
