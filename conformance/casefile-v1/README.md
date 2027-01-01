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

A completed focus or public exercise prints one JSON object on standard output after cleanup. Both modes return zero for a completed exercise. A failed check or cleanup returns a nonzero status. The explicit paired delivery command also checks admission and qualification. It exits 3 after emitting a held comparison. A missing prerequisite or failed comparison can refuse earlier. Parse only a complete object, and require the appropriate exit status, selection, external admission and qualification before relying on a release verdict. The current release decision is **hold**.

The BPIM_CASEFILE_RECEIPTS=1 setting enables a separate diagnostic stream in the installed server. Enable it only for the disposable public fixtures. Dispatch attaches a static registry name to a settled response. The observation layer emits that name and status only. An unrecognized path and a transport rejection before settlement have no member tag. The ordinary issue 6 stream keeps its existing format. Neither public control services nested under the guard story nor the exact comparison emit member observations for this projection.

For each operation, inspect the http array. Each entry gives the suite, service lifetime and counts of 200 and 409 settlements. The two registry lifetimes share a case database across restart. An empty list means no attribution in the selected exercise. Both the direct provision replay and the changed-title conflict are checked against the first service counts, followed by an exact replay and readback after restart. The other consumer suites assert their own state and evidence. A 409 alone does not identify a refusal code or prove no effect. A 200 may be a replay. Counts never earn automatic operation credit.

The boundary projection checks the native operation mapping, seven setup or operator commands, profile declarations, 43 refusal entries with 42 distinct codes and the member contract rows against the reviewed documents. It keeps administrative prerequisites and unobserved behavior explicit. The public recovery command also requires two sets of targeted changed-receipt, duplicate-effect, duplicate-submission and changed-successor controls on relocated evidence. These followed the actual consumer receipt checks. The reconciliation controls separately alter copies of those observations and the proposed disposition. The title of a synthetic case serves as a per-run leakage marker. The projection must exclude it.

### Outstanding evidence

The exercise does not qualify the extension. It still needs actor and role binding for individual exchanges, stored effect and refusal pairs per reachable guarantee, the exact private rerun and independent external admission. Several operator, unavailable-profile, migration, contention and profile-specific outcomes are only linked to provider assertions or descriptions. Those cells retain held credit. Missing public or private inputs, mismatched receipt inventories and a proposed positive verdict stop the corresponding check.
