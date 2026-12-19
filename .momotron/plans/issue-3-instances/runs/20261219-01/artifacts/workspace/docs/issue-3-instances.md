# Definition invocation profile

The `bpim.workflow-definitions/1` discovery endpoint advertises `invoke-definition` and the targets `issue-graph` and `process`. An owner invokes an exact published definition and plan revision in the case namespace with an observed case generation and an idempotency key. The server resolves the stored normalized graph. The arguments are `definition`, `plan`, `target` and `bindings` (a JSON object of supplied strings).

For legacy cases the plan pin must refer to an existing plan. For managed cases the currently approved plan must contain the reserved `formula_pins` list of exact local workflow-definition pins. The list is validated when the plan is written. An empty list authorizes no formulas. Pending or rejected proposals confer no dispatch authority. A committed invocation receipt can be replayed by the authorized owner after supersession at the same generation. New dispatch and ordinary claims require the active plan, while ordinary completion uses the existing live-acquisition rules.

A fresh key creates a distinct invocation even if resolved parameters are equal. Key comparison uses the supplied map before default resolution and normalizes explicitly local top-level pins. A changed target, edition, plan or supplied map conflicts. The original acknowledgment is persisted in the same transaction as all generated resources. Failure rolls back the entire transaction.

Binding is restricted to declared string parameters. Missing required parameters, unknown names, malformed text and nonstrings are rejected. Empty defaults are legal. The resolved map and defaulted names are retained alongside the supplied map on the invocation. Beads title and description text is rendered in one pass, preserving braces within supplied values. Native title text is literal. Supplied bindings have a 256 KiB UTF-8 JSON size limit and rendered titles and descriptions (including formula description) have a combined 1 MiB UTF-8 limit. The HTTP invocation body is limited to six times 256 KiB plus 8 KiB for encoding overhead. These limits are checked before materialization.

The acknowledgment contains an invocation pin, target, source-local step mapping with occurrence and input pins, and for process invocations a run pin and template pin. The invocation records the frozen source edition, source digest and provenance, plan, bindings and mapping. Each occurrence points to its bound input and the dependency pins. Each dependency names its prerequisite and dependent instance occurrence IDs and its source edge. The protected generated input carries the bound step and source locator or native node provenance. Claims and outcomes link to the original dispatch and pinned inputs.

The process target persists a `bpim/process-definition` revision with the unbound graph, declarations, source edition and compiler identity `bpim.process-template/1`. Identity is case-local and derived from the source edition and compiler. Native start/end, role and flow data survive in the graph. Each process run has an independent mapping from template step IDs to occurrence/input pins and its own state. Worker completion appends a run revision containing the new step state and outcome, atomically with the occurrence and evidence. Pinned reads retain historical revisions and current run reads reflect accumulated outcomes. Both targets use the ordinary scheduler, so successful prerequisite completion enables dependent work and a failed prerequisite blocks it. The public dependency-edit route refuses either endpoint when it is a generated occurrence.

Dynamic bonding, ephemeral execution, retention controls and native parallel gateways are outside the supported profile and are rejected by the publication or invocation allowlists before materialization. This is a bounded workflow provider with durable resources and receipts.

## Public example

With the installed service running as described in the README, set `BPIM_BASE_URL` and `BPIM_TOKEN` to the owner credentials and run `uv run --locked python scripts/invocation_example.py`. It creates a case, publishes the checks formula and invokes each target with different supplied bindings. The printed acknowledgments contain pins suitable for `bpim show CASE_ID RESOURCE_ID --revision REV`. The generic CLI also accepts `bpim workflow CASE_ID invoke-definition --generation GENERATION --request-id KEY --data-file ARGS.json` with the arguments above.

| Fixture | Issue graph | Process |
| --- | --- | --- |
| checks.toml | Fork and join | Fork and join |
| checks.edn | Fork and join | Fork and join |
| linear.toml / linear.edn | Linear | Linear |
| linear.pim.edn | Literal native tasks | Literal native tasks |
| momotron-adapted.edn | Native tasks and roles | Native tasks and roles |
| momotron-original.edn | Publication refused | Publication refused |
| parallel-explicit.edn / parallel-implicit.edn / namespace-lock.edn | Publication refused | Publication refused |

## Verification

Worker run `issue-3-instances/20261219-01` exercised the installed HTTP service against disposable Podman PostgreSQL databases, with service processes stopped and restarted against the same database for replay checks. `tests/test_instances.py` adds ten parameterized integration cases. They exercise both Beads encodings on both targets, concurrent join acquisition, each sibling failure, generated-endpoint sealing in both directions, protected input and occurrence writes, native literal labels and ordinary completion, default provenance and conflicts, historical editions, managed rejection and approved pending amendment, stale-base completion refusal, pre-commit rollback, size bounds, concurrent differing bindings, cross-case refusal and lost-response receipt recovery.

- `uv run --locked pytest -q` passed all 41 tests in 104.30 seconds on the final run, including the previous 31 tests.
- `ruff check src/bpim tests scripts/completion_example.py scripts/invocation_example.py` passed.
- `uv run --locked pyright src/bpim tests scripts/completion_example.py scripts/invocation_example.py` reported zero errors, warnings or information messages.
- `scripts/invocation_example.py` was executed against a separate disposable service and database and produced both target acknowledgments.
- `git diff --check` passed. The existing dependency lock was sufficient. A separate fresh checkout was not exercised.

