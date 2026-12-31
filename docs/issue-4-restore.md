# Isolated restore and original-authority replay

Restore installs one sealed source cut into a separately provisioned, empty PostgreSQL provider. The original resource, revision, occurrence, attempt, decision, invocation and scope identities are preserved. The destination receives an explicit installation identity and service origin. It begins in `replay-only` at source generation `g`, with no active leases. Source C, the source routing address and both profile digests are preserved in the destination's restore provenance. The original source remains sealed.

## Native Rust operator procedure

Use `bpim_importer` on the empty destination for installation. Save the owner-verified source ticket and obtain the destination installation UUID with `BPIM_IMPORT_DATABASE_URL` set to the importer DSN and `bpim destination-id`. Prepare a protected JSON request containing `ticket` and `destination`. Set `destination.installation` to that UUID, `destination.origin` to the new service origin and `destination.authority` to the independently checked original owner, workers and historical humans from the ticket. The installer provisions the schema before import. Keep operator credentials out of the service process.

Copy the complete package to a 0700 transport directory, preserving the modes of `inspection/` and `private/`. Copy the 0600 key to a separate 0700 directory. With the source offline, set `BPIM_ARCHIVE_KEY_FILE` to the copied key and `BPIM_ARCHIVE_ROOT` to the empty destination root. Run `bpim import-case --request /protected/request.json --package /protected/transport`. An interrupted installation can retry with the same request and storage. Keep the destination in replay-only mode while collecting proof.

For retirement verification, reconnect both installations as `bpim_verifier` using `BPIM_VERIFY_SOURCE_URL` and `BPIM_VERIFY_DESTINATION_URL`. Set `BPIM_ARCHIVE_ROOT` to the original source root, `BPIM_RESTORE_ROOT` to the destination root and `BPIM_ARCHIVE_KEY_FILE` to the protected key. Run `bpim verify-restore --request /protected/request.json`. The verifier compares the sealed history, package and installed facts and bytes under both case locks. It commits the proof at source before releasing the destination lock. The owner separately activates the destination with the pinned cut and private digest. Activation ends eligibility for a fresh replay-only comparison.

`tests/restore.rs` exercises disconnected admission, historical worker and frozen human replay, operator confinement, concurrent imports, proof rollback and activation. `tests/archive.rs` covers authenticated malformed packages and same-digest isolation.

## Managed Casefile recovery

Use the public Client at the destination with its rotated credentials. Discover Casefile, reopen by case ID, and have the owner call `restore_status` on the replay-only descriptor. Save the original descriptor and a fresh operation key. After the source verification transaction commits, pass the verifier report to `activate` with that descriptor and key. Protect the report as operator material. The activation permit binds the verified cut to the destination installation, address and storage. A lost acknowledgment can be recovered with the identical request even after restart. Open by ID again for generation two.

The supported source generation is one. Imported claims and reservations remain historical. Original callers can replay exact prior requests while the case is replay-only. Live work requires a current authorization and a fresh claim. The managed restore fixtures compare historical revisions, observer producers, child bindings, integration and cleanup effects, and exercise stale authority after activation.

## Restart and authority

Use `bpim_app` for traffic, `bpim_installer` for migrations, `bpim_storage` for byte repair, `bpim_importer` for admission and `bpim_verifier` for independent comparison. Use separate logins on each installation. Import never provisions credentials. Preserve historical principal names, rotate tokens and configure every historical reviewer as human. Keep each installation's origin and private directory identity stable on restart.

Protect the authenticated ticket, archive key and both package directories. Provision each destination independently. Import into a new database and an independent empty 0700 object directory. After an interrupted response repeat the same request against the same directory. If evidence differs, halt traffic, preserve both stores and inspect the mismatched identity or bytes. Never repair a failed admission by hand-editing historical rows. The source must remain sealed for comparison. Retain a replay-only destination until the source proof is committed.

Use `restore-status` as owner. During replay, the original caller can recover its own exact keyed responses, including private attempt proofs. Frozen review authority still applies. On the destination, submit `activate` with `scope_id`, `cut` and `private_digest` and retain the request key. An activation retry uses the same original descriptor. Reopen at the next generation before claiming new work. Source grants remain historical and cannot authorize new work. The other configured accounts cannot inherit owner or historical worker rights through configuration alone.
