# Casefile 1.0.0 installed exercise

Run from the delivery root on Linux with the locked Rust toolchain, Node 24, Git, Bash, tar, GNU core utilities, curl, rootless Podman and a local `postgres:16-alpine` image. Use synthetic principals on the owned disposable service. Admit the database image in advance. Leave the loopback port free. The command uses a fresh storage root, prefix, Cargo target and database stores under private scratch. The default can fetch the two locked dependency sets. For an air-gapped build supply the reviewed Cargo source cache containing both lockfiles' packages and set `CASEFILE_OFFLINE_BUILD=1`. Set `CASEFILE_TEST_PORT` to choose another free loopback port. Do not export service credentials to this command.

```sh
bash conformance/casefile-v1/run focus
bash conformance/casefile-v1/run public
```

`focus` builds the package, extracts it, installs both service programs and a separate driver with a path dependency on that package. It compares the full live HTTP catalog, member GETs and reflection against the driver, the [inventory](inventory.tsv), the declaration pins and the [manual review](../CASEFILE-REVIEW.md). An incompatible revision must refuse before open. A new case, its second identical delivery and a changed-title conflict are read back using a fresh driver after service restart. The test checks both identities and original heads. A stopped endpoint and a service with its disposable store stopped must fail. The provider selection includes the documented [paired scope regression](../CASEFILE-REVIEW.md#p5). The ordinary and protected roles have independent positive controls and protected before and after reads. Public package metadata, ordinary history permissions and guarded command admission are different checks.

`public` also runs the role, ownership, decision order, child, archive and activation providers and the public work, relocation, guard cycle, interruption and serial successor exercises. It requires no draft installation. Use a fresh checkout and run the commands in order on one machine without other changes. The consumer fixtures and pin verifier ship as part of the test material. The driver links to the extracted public package. The rehearsal makes no edits to that package's service implementation. The command does not publish or run the Core harness.

## Optional comparison

Only an authorized operator with both approved inventories and the pinned runtime may use the following form. Follow the [separate input procedure](../consumer-v1/README.md#opt-in-local-comparison). Supply the canonical read-only root at the admitted location. Install the documented runtime and frozen harness prerequisites before starting. Keep its cache, any temporary output and application state outside the supplied directory. No draft path is inferred by the public runner.

```sh
bash conformance/casefile-v1/run paired "$CONTRACT_INPUTS"
```

This form requires inventory agreement, verification on both sides of the local installation runs, direct consumer checks, both sets of cycle controls and the original external baseline plus four isolated selections. The current draft adapter recognizes a known admission refusal. The observation of that refusal never supplies an external positive. A change to the expected admission outcome needs comparison against the original receipt contract. Missing or changed inputs, unavailable prerequisites or an unexpected harness outcome stop the run. The paired path is unverified for this revision. Hold the draft result until rerun.

## Reading a result

`members.json` fixes the reviewed discovery revision, signature, argument, success, guard and example digests. The independently maintained inventory lists the caller, operation path, fields, state predicates, expected effect and refusal family. Its member-by-member review companion is [Casefile v1](../../docs/specs/casefile-v1.md#members). `witnesses.tsv` enumerates exact provider test identities, including both lock orders, pending and completed deliveries, original receipt recovery, expiry, role changes and restore. For reverse lookup select the `assertion` in the `suite` target with `cargo test --locked --test TARGET NAME -- --exact`. Use the consumer [operation guide](../consumer-v1/README.md) for the corresponding public driver cases. Keep the issue 6 report and its frozen files separate.

Exit zero means the selected exercise and its diagnostics finished. The result always carries `qualified: false` and disposition `hold`. The command cannot authorize release. A failed observation, missing case, unexpected result, unavailable database or cleanup error returns nonzero. Only the restricted observation projection is suitable for local inspection. Do not store credentials, private transcripts, locators or raw evidence in a report. The temporary prefix, raw test output and stores are disposable.

### Outstanding evidence

A reflected operation is a declaration. A named provider test is supporting evidence. Neither proves a live downstream invocation of that specific member. The current attribution covers the direct registry checks. Many other members run inside existing consumer scenarios without machine joins from each HTTP operation and actor to each state and receipt observation. The operation-family contrasts in the TSV are requirements awaiting that reconciliation. The operator-only commands, unavailable-profile matrix, independent Rust Client refusal matrix, complete race and failure inventories and live delivery-fault links still require individual evidence before an installed release. The mutation checks on the projection exercise report integrity, not another database transaction. The test-only public consumer separately challenges actual receipts and successors.
