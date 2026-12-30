# Conditional retirement and the local archive walkthrough

## Native Rust retirement

Run the installer to upgrade the source and verification target to schema 5. Preserve both installation identities. For an older unsigned verification record, repeat `bpim verify-restore` against the same isolated replay-only destination before activation. The verifier can add a signature only to matching evidence. A destination that has already activated cannot supply a fresh replay-only comparison.

After verification, the source owner calls `retire_case(&case, &ticket.entry, key)` on the native session or HTTP client. The HTTP route is `POST /bpim/v1/casefiles/{id}/workflow/retire`. Send `Idempotency-Key` and the JSON descriptor below. The native client supplies generation from the case. Use the locator and both digests in the verified ticket. Keep the key and descriptor for retries.

```json
{
  "scope_id": "SCOPE_UUID",
  "generation": 1,
  "cut": 12,
  "handle": "HANDLE",
  "locator": "LOCATOR",
  "inspection_digest": "PUBLIC_SHA256",
  "private_digest": "PRIVATE_SHA256"
}
```

The wire example assumes generation 1 and cut 12. For `bpim workflow "$CASE_ID" retire --generation 1 --request-id retirement --data-file retire.json`, omit the `generation` property from the file. The CLI takes it from the flag. The owner authorizes retirement. Workers, historic reviewers, storage operators, importers and verifiers cannot authorize it. An activated copy and an integrity check alone supply insufficient evidence for purge.

`retiring` identifies durable intent. A retry rechecks the live sealed inventory, cut, proof, both profiles and registered bytes. `retired` identifies committed SQL purge. The owner can check `archive_status` for `cleanup_completed` and retry the original request to finish pending object deletion. The catalog retains the original cut after journal removal. The case, factory request, owner, integrity ticket, signed restore proof, retirement intent, terminal response and protected package survive. Keep the package and key available for another disconnected import.

Run `cargo test --test restore retire_verified_source_only -- --nocapture` for the real PostgreSQL permission, contention, rollback and restart checks. The test starts independent HTTP service processes and witnesses lost replies, exit status and closed listeners after intent, purge and cleanup. It compares a neighboring case with identical object bytes and imports a fresh copy after shutting down the original source.

## Measured walkthrough

Run `cargo test --locked --test distribution external_archive_consumer -- --nocapture` for a disposable run. `scripts/check` repeats the exercise with a separately built downstream crate and the extracted distribution. The harness bootstraps and installs three dedicated clusters. To supply your own **empty and disposable** installations, set `BPIM_SOURCE_APP_URL`, `BPIM_SOURCE_VERIFY_URL`, `BPIM_FIRST_APP_URL`, `BPIM_FIRST_IMPORT_URL`, `BPIM_FIRST_VERIFY_URL`, `BPIM_SECOND_APP_URL` and `BPIM_SECOND_IMPORT_URL` to their role-specific Unix socket URLs. Run `cargo run --locked --example archive`. The example generates a temporary key and removes its stores on exit. Use the operator procedures for durable installations.

The example registers identical bytes under two scopes, runs the same pinned definition with two repository bindings, completes one step and keeps a grant outstanding. It seals the first case, inspects the public manifest against the pinned digest, checks selected secret markers, imports twice into the first installation and recovers the original worker receipts. Independent comparison precedes retirement. The owner retries the terminal request, advances the other case, checks its file and closes the source provider. The second import uses only the copied pair and the separately copied key. Both destinations exercise activation, stale-key fencing and a new claim.

The JSON record contains a cut, public and private byte lengths, cumulative time through sealing, publication and transport time, and each destination's import, retry and replay interval. The first destination total includes verification, retirement and neighbor checks. The final wall time includes provider startup and shutdown and excludes cluster provisioning. All times are microseconds measured with a monotonic clock. Machine load and database configuration affect these observations.
