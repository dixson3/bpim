# Execution ownership and named handoff

The `ownership` profile is installed on the Casefile service. It uses the same Bearer session, Core request, package authority, case target and case-scoped key as the [guards profile](native-guards.md). Storage schema 7 extends the commit function on a verified schema 6 installation. `install` runs the migration transaction with the installation lock. It checks both ordinary-scope and native integrity and preserves the original receipt and revision rows. A failed check leaves the prior installation in place. The v6 runtime refuses v7. Restart the new service before accepting calls.

## Admission

Use `Client::casefile()` to negotiate. Use `guarded(name, key, &GuardedCommand { case, expected, input })` on the negotiated handle, or `Session::guarded` for an embedded caller. Use a new key for a new command. Both paths check a positive generation and the canonical scope. The server binds the authenticated principal. Correlation, caller metadata, display names and operation labels convey no privileges.

1. The owner enrolls any existing active case using the full observed `guard-state`. New package cases enroll atomically at creation. Register each participating worker with `grant-worker` and an absent membership guard. A delegation is possible only to a configured nonhuman case member. Identity comes from the trusted credential map. Rotate credentials at the provider and restart to cut off an old credential.
2. Select an exact `occurrence` pin from ready work. The owner calls `authorize-run` with a fresh lowercase `run` UUID, `worker`, `submitter` and `occurrence`. The run revision authorizes the named tuple for that case, generation and occurrence revision. Use the same principal for both names for self-submission. A delegate still requires its own credential. Worker membership alone gives no run rights. Neither a generic writer nor an owner has implicit execution authority. Worker membership excludes decision authority.
3. The named worker uses `claim` with `run`, `occurrence` and `duration_seconds`. The service checks eligibility after waiting for the case lock. The private reply returns `attempt`, `run`, `occurrence`, `head`, `deadline` and a fresh 256-bit `token`. The attempt snapshot pins the actual dispatched plan, inputs, guidance, role, run, registered worker and submitter. It also records the occurrence, actor, installation generation and predecessor fence. Native and definition-generated work use this same path.

Every write carries the following `expected` map. Its keys are relative resource IDs. A value is the observed revision UUID. Null asserts that a head is absent. Missing, extra and duplicate keys are rejected.

| Member | Expected keys | Additional input besides run and occurrence |
| --- | --- | --- |
| authorize-run | occurrence and absent `workflow/run/{run}` | worker and submitter |
| claim | occurrence, run, `workflow/ownership/{occurrence_id}` | duration_seconds |
| heartbeat | occurrence, run, ownership and attempt | attempt_id, token, duration_seconds |
| release | occurrence, run, ownership and attempt | attempt_id, token |
| handoff | occurrence, run, ownership, attempt and target run | attempt_id, token, target_run, duration_seconds |
| redeem | occurrence, target run and reserved ownership | reservation_id, duration_seconds |
| cancel-handoff | occurrence, target run and reserved ownership | reservation_id |
| expire | occurrence, current run and ownership | none |
| revoke-run | occurrence, run and ownership | none |

An acquisition or reservation owns the slot exactly while its deadline exceeds the post-lock database clock. Claim and redemption measure their duration from that clock. A heartbeat adds the requested duration to the live deadline. Durations are whole seconds from 1 to 3600 inclusive. Heartbeat changes the ownership revision. Carry forward the returned `head` with the original private proof and exact attempt pin. The first claim observes an absent slot. After any transition use the returned head or read `workflow/ownership/{occurrence_id}`. Ready enumeration is an observation. The locked eligibility check governs acquisition.

## Transfer and fencing

The sender must present its proof, attempt, exact held head and the revision of the owner's destination grant. The target run must name the same occurrence and a different worker. A commit simultaneously ends the source acquisition, writes a fence, installs one named reservation and replaces the old credential verifier. The reservation ID is a public reference. Its recipient must authenticate and use the target run and reserved head to redeem. Redemption creates another immutable dispatch with a new attempt and token. The sender gets the reservation, target, deadline and head. No recipient secret exists at the transfer commit.

The recipient or owner may cancel a live reservation. The current worker can release a held attempt. The owner can revoke the precise run, ending only an acquisition or reservation on that run. After the deadline the owner or assigned worker can journal expiry. A new claim can also terminate an expired slot and acquire its replacement in one transaction. Release, cancellation, revocation and expiry leave a historical ownership revision. Each transition points to its predecessor. The fence names the old head, actor, generation and reason. `show` and authorized `history` have no bearer proof. The lease verifier and legacy proof positions are private. The original plaintext grant is recoverable through the authenticated private receipt.

Use `submission_context(case, attempt, head)` for a non-consuming authority check. Only the currently named submitter can obtain it. The returned public facts identify the run, worker, submitter and exact active head. The answer is immediately stale if the head changes. Any consuming submission handler must repeat `Work::submission_authority` inside its own locked transaction and recheck the remaining completion conditions. A legacy native attempt has no invented delegate. Managed calls cannot renew it after cutover. Allow that lease to expire before acquiring a new managed attempt. The existing native completion and review routes keep the guarded-case fence.

## Recovery and verification

If delivery is uncertain, retry under the same principal with the original operation, key, generation, expected heads, arguments and context. The result carries the original call, cause and transaction. A recovered acknowledgment has no admission effect. A displaced attempt still fails at the current slot. Changing a token, attempt ID, scope, generation or request under an occupied key cannot create a second effect. A disabled run or removed identity loses private access. The receipt comparison stores a digest in typed proof positions. Exact typed local pins normalize the optional scope, while opaque evidence remains intact.

`cargo test --locked --offline --test ownership -- --test-threads=1` runs authenticated requests against independent private PostgreSQL clusters. The reusable assignment builder and `Contention` fixture in `tests/support/ownership.rs` use a real held case lock and the recursive `pg_blocking_pids` wait graph. The expiry test waits for the server deadline after witnessing both contenders and checks progress in a second case. The private observer in `tests/support/guards.rs` compares committed heads, frames, receipts and leases. Constraint triggers inject failure at commit. A dropped reply is recovered after reopening the provider, including its private correlation and proof. `tests/guards_upgrade.rs` separately covers predecessor drift and rollback under installer credentials.
