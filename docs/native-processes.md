# Running a pinned process through Casefile

Schema 9 verifies the v8 installation before admitting the two definition writes to the managed journal. Upgrade through the installer. A native v5 predecessor can use a separate Cargo target directory. Give `BPIM_TEST_V5_BINARY` the absolute path of that build's `debug/bpimd` and run `cargo test --locked --offline --test guards_upgrade -- --include-ignored --test-threads=1` against the current build. The live predecessor fixture owns a private temporary archive directory.

## Discovery and registration

Use `Client::casefile()` and `CasefileClient::definition_profile(case)`. The `native` entry advertises `bpim.workflow-definitions/1` with its original grammar, graph targets, limits and bindings. The `mounted` entry advertises `bpim.mounted-process/1`. Check `definitions::supports` and `definitions::portable::supports` independently against the case address. The mounted profile requires plan, process, role reference, accepts and projection support together. Discovery and `validate-definition` use the same scoped, authenticated BDP service as the managed writes.

1. Supply `name`, `source_id`, `format` and `source` to `validate_definition`. The logical mount is a data identifier. The provider hashes the original UTF-8 bytes including line endings, and returns the parsed graph with those bytes. The mounted reader shares the bounded EDN reader and linear process graph checks. Role references stay in the dispatch as data.
2. Use `guarded("publish-definition", key, command)` with that input and the observed `definition/{name}` head revision or null. Keep the returned pin. `resolve_pin` with the case scope and exact revision reads the original edition after republishing.
3. Use `put-revision` with kind `plan` and the exact editions in `body.formula_pins`. A mounted issue plan goes in `body.mounted_plan` as a `mounted-plan-edn` definition. Select the leaf with `body.subject` and `body.hook`. Its process path has to resolve to one authorized mounted process edition. The control fixture in `tests/fixtures/definitions/control-plan.edn` demonstrates the bounded namespace, epic and issue forms. Install the revision through the policy and proposal operations.
4. Use `invoke-definition` with `definition`, `plan`, `target`, and `bindings`. Expect the observed `workflow/active-plan` revision. Native targets are `issue-graph` and `process`. A `mounted-process-edn` definition uses `process`. Repeat a lost call with its original key. A different launch key starts another invocation. Process invocations share the compiled template for the same edition and compiler. Each gets its own run, dependencies, bound inputs and occurrence pins. Inspect those exact pins through `show` or `resolve_pin`.

## Result contract

Acquire the generated occurrence through the ownership profile. For managed completion include the process run's current revision in `expected` whenever the occurrence dispatch has a run ID. A mounted pass requires `submission.evidence.result` with exactly these fields.

| Field | Source |
| --- | --- |
| `producer` | Entire stored occurrence dispatch, including step, ordinal, case generation, pins and invocation identity |
| `attempt` | Exact acquisition pin |
| `digest` | Published definition's lowercase SHA-256 |
| `outputs` | Declared task fields, typed according to `accepts` |

The provider checks the grant, submitter, live acquisition, dispatch, approved edition and result before committing. A malformed value leaves the lease available to correct the submission. An explicit failure without an amendment reopens the first mounted failure once. Acquire the new occurrence revision with the observed ownership head and the current process run. A second failure exhausts the run. Each accepted attempt retains its own immutable submission. The consumer handles worker envelopes and workspace artifact verification.

Read `process-result` with the returned submission pin. The submission retains the complete accepted request and its digest. `projected` contains the named end outputs. Each run output links the exact producer, attempt, submission, digest and value. `process-checkpoint` returns the canonical case store address, generation, journal sequence and process heads under the case lock. Compare cursors within one store, case and generation. Follow each head at its returned revision to read a consistent cut after another writer commits or the service restarts.
