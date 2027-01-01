# Casefile provider authorization evidence

The [issue 7 functional review](../conformance/CASEFILE-REVIEW.md#p5) maps each evidence category to [CF-Boundary](specs/casefile-v1.md#cf-boundary) and describes the paired cross-team witness. The [member index](specs/casefile-v1.md#members) lists the actor restriction per call.

These checks use synthetic identities and loopback providers with disposable databases. The ordinary HTTP requests in `tests/resources.rs` and `tests/history/mod.rs` use reqwest and JSON or newline-delimited JSON. Test setup handles provisioning, daemon restarts and independent accounting. The HTTP caller has no database session. The history comparison also checks counts obtained separately by the fixture.

## Public contract and ordinary roles

| Policy | Executable evidence | What the test compares |
| --- | --- | --- |
| Public metadata is stable across actors and ordinary changes | `resources` / `public_catalog_is_stable_across_principals_and_restart` | Descriptor revisions, public role and read-only declarations for selected members, full catalog, validators and empty cached replies before and after a restart. A neighboring ordinary Issue is still readable by its owner. |
| Registry visibility follows the provisioner | `resources` / `provider_registry_preserves_ordinary_owner_membership` | Two principals use the published registry operations with the same title and local key. Each provisioner recovers its own descriptor on retry. After restart each list equals its initial set plus its own new case and each owner opens the corresponding case. |
| Read and write grants belong to the individual ordinary scope | `resources` / `history::reader_and_writer_follow_the_grant_of_each_scope` | An observer can read current and pinned data. Its update receives 403. The editor can update. The other scope contains an identically named Issue with a separate owner, history and current body. The shared-scope grants confer no read access there. |
| Rotation takes effect when the queued request is served | `resources` / `history::history_survives_editor_rotation_and_neighbor_updates` | An editor reads the scope capabilities before queuing an edit. The published capabilities stay equal but the queued request gets 401 after restart. An observer gets 403 while a neighboring owner commits. The original head, export records, feed and ledger counts stay equal. A current editor can then advance that head. The old revision remains readable. |
| Permission problems carry a fixed public representation | `resources` / `problem_contract_detects_added_fields_and_links` | The same synthetic problem is accepted with its expected status and rejected with a success status, an extra diagnostic or unsolicited response metadata. `history::export_comparison_requires_exact_content_and_total` checks the comparison against a changed row and an extra write. |
| Public service metadata survives activation | `restore` / `protected::published_metadata_is_stable_across_activation` | The descriptor and package registry, including their validators, are identical before and after activation. The fixture checks a generation increment and successful cache revalidation. |

The registry uses documented operations after public discovery. `safe` is an advertised property of the installed member. Fetching the description exercises an HTTP read and does not execute the described command. History observations compare immutable records, ordering, scope, change ordinal and totals. Each independent export can issue a new resume cursor.

## Related workflow evidence

The existing `restore` fixtures in `tests/calls/protected.rs` also distinguish active work with an outstanding lease from sealed, replay-only and retired records. They use an independent fixture-side inventory. Only the public metadata test from that file was rerun for this report.

These existing `decisions` fixtures use the application’s supported clients and setup facilities. Their assertions are specific to the scenarios below. They provide complementary evidence for the provider’s business rules. They cannot establish the same results for every generic HTTP operation.

| Area | Regression source | Evidence boundary |
| --- | --- | --- |
| Process definitions | `tests/support/processes.rs` | Mount inventory, plan and selector interpretation, invocation declarations, mounted outcome and retry, native dependencies and bindings. |
| Membership and assignments | `tests/support/decision_orders.rs` | Completion and assignment turnover, current membership on lost-reply recovery, preserved call identities, dependency order and the rule that a proposal cannot make its author an approver. |
| Decision authority | `tests/support/generations.rs` | Answering human, rejection leaving the gate closed, shared-edition actor and proof following restart, decision projection and revision history. |
| Parent and successor | `tests/support/restored.rs` | Straight and held delivery cuts, parent links, original settlement reply, pending continuation, recorded decision, separate integration and cleanup evidence. |
| Historical authority | `tests/support/restored_live.rs` | Original worker replay, dormant leases and reservations, pending human decision, activation and a fresh acquisition with new authority. |
| Owner and worker responsibilities | `tests/support/sealing.rs` / `owner_lifecycle` and `tests/support/delivery.rs` / `recover_lost_start` | Distinct authority to close and seal, and an assigned worker recovering the original start result. |
| Action and continuation authority | `tests/support/settlement.rs` and `tests/support/continuation.rs` | Both settlement and revocation orderings and a human-authorized replacement. |
| Source lifecycle | `tests/support/retirement.rs` | Sealed client restrictions, authorized replay-only reads, original case and receipt identities, owner-only retirement, restricted reads after intent and retained facts after purge. |

## Reproduction and limits

Use `cargo test --locked --test resources` and `cargo test --locked --test restore protected::published_metadata_is_stable_across_activation -- --exact`. The related workflow groups are `cargo test --locked --test decisions processes::`, `cargo test --locked --test decisions generations::` and `cargo test --locked --test decisions restored::`. Use the repository’s isolated PostgreSQL fixture and locally installed tools. The synthetic response controls run without a provider.

When checking an existing provider change, select the relevant fixture in the following order.

1. Verify discovery, membership and visibility at the installed HTTP service. Check the response status separately from the problem document. Only the standard authentication and authorization problems named in the tests have an exact representation check.
2. Check the two scope histories at the same local resource name, including the positive write. The state comparison covers the ordinary stream and fixture counts. It does not inspect every workflow or stored file on each ordinary request.
3. For the actor and lifecycle checks run `cargo test --locked --test decisions orders::` and the groups above. Additional named tests in that target are `sealing::owner_lifecycle`, `delivery::recover_lost_start`, `continuation::authorized_replacement` and `settlement::settlement_and_revocation_in_both_orders`. The independent HTTP tests and the application fixtures are separate sources of evidence.

The role checks cover the named permissions and normal requests in these fixtures. The two owner registrations use distinct principals in the same installation. The overlapping ordinary records use independently scoped ownership and a shared test administrator. This evidence does not establish every team, generation, operation, actor and lifecycle combination. No generalized bypass testing, vulnerability discovery, production traffic, external team records or real credentials are part of the procedure. The public metadata assertions cover static discovery. The complete independent evidence inventory and full cross-product of protected effects remain unverified.

## Two-owner functional regression

The [paired case](../tests/calls/protected.rs) observes an ordinary positive write and read, a successful authorized protected change, ordinary and managed refusal responses, and the authorized owner’s protected evidence on the same temporary installation. The [P5 assessment](../conformance/CASEFILE-REVIEW.md#p5) distinguishes the HTTP observations from the independent database and evidence comparisons. Execute the named case with `cargo test --locked --test restore protected::paired_owner_visibility_and_unchanged_case_evidence -- --exact`.
