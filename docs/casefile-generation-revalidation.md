# Casefile generation revalidation

For callers recovering on a changed installation, follow [CF-Generation](specs/casefile-v1.md#cf-generation) and the [restore evidence review](../conformance/CASEFILE-REVIEW.md#p9). The [operator mapping](native-casefile.md#operator-field-mapping) separates private verification from the public case operations.

The tested source is `e4f5aa5d1181ddc585762051fa52e8e2a387adf7`. It extends mounts at `16eb2d40b25ff4c75262e703d695f4d5c9d8879f`. The [operator guide](native-generations.md) describes the authority and pin rules. The [shared fixture](../tests/support/casefile_mounts.rs) uses public synthetic inputs and one immutable process pair for both hooks. The [review source](../tests/fixtures/definitions/casefile/review.edn) explicitly declares the source subject parameter, and approval declares choice, actor, request and subject. The provider records the answering principal and the durable request ID. No role file is executed.

## Focused checks

The HTTP scenarios use the discovered Rust Client and independent PostgreSQL 16 cases. The three inherited generation tests passed on the mounts handoff before the extension. On the tested source the following checks passed.

| Command | Evidence |
| --- | --- |
| `cargo test --locked --test decisions generations:: -- --test-threads=1` | 8 passed. The 3 inherited cases, the three B outcomes, the ordinary retry control and shared-edition observer authorization after restart. |
| `cargo test --locked --test decisions processes:: -- --test-threads=1` | 7 passed. Both selectors, four mounts, independent declarations, retry and strict controls. |
| `cargo test --locked --lib case_evidence:: -- --test-threads=1` | 1 passed. The authenticated but incompatible discovery contract was rejected. |
| `cargo fmt --all -- --check` and `cargo clippy --locked --all-targets -- -D warnings` | Both passed. |

[Cycle tests](../tests/support/casefile_cycles.rs) close A and reopen its original owner with B. B waits independently for the human answer or the required audit. Both success paths close. A third B keeps the owner guarded and the dependent waiting, with the single failed required audit as the only blocker. Replay retains the same receipt. The ordinary work control exhausts on its second submission. [Human authority tests](../tests/support/generations.rs) cover invalid requests, stale decisions, swapped grants, replay, altered projections and rejected ordinary work access.

The restarted service supplies immutable records, artifacts and an authenticated cut. After the test drops the service, the relocated reader compares prior and current pins, output producers, bytes, counts and cursor. The [hook checks](../src/workflow/generations/proof.rs) also reject individually modified outputs and producer links in copies signed by a fresh test authority. The public evidence view grants read access only. These checks cover the synthetic managed story. The separate private runner, sealed resume exercise and full qualification remain with their scheduled steps.

## Inventory

The predecessor comparison `git diff --name-status afc1312a618cc6f808897abc94f4bf76f81d6e73 3a14096b2afeb51db6e3dcb2e173bb045597cd00 -- . ':(exclude).momotron/**'` yielded 60 inherited delivery paths, 40 added and 20 modified. This continuation touched 8 of those paths. The task reply declares the cumulative edits from the mounts handoff including the adjusted shared fixture and this note. No database schema change was required.
