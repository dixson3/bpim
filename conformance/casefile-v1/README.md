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

## Installed settlement and effects

The installed exercise runs a second synthetic service on the selected port and uses the next loopback port for a separate destination. Reserve both ports. The two stores use separate database containers and owner roles. The downstream adapter loads the Rust Client from the extracted package. The installed command-line utility performs the operator steps. Service responses provide the evidence for package dispatches.

| Case | Actor, observed state and action | Required observations |
| --- | --- | --- |
| A3 worker lifecycle | The owner assigns two synthetic workers to a single occurrence. The named worker claims it and extends the lease. | The owner cannot claim as a worker. A heartbeat replay returns the original receipt. A handoff suppresses the holder token, only the recipient succeeds, and settlement changes the attempt. |
| A3 cancellation and expiry | The recipient releases. A new reservation is cancelled. A short claim is made against the returned head. | Premature expiry is refused. After the lease interval the provider must identify the ended attempt. Expiry and revocation both replay their original receipts. |
| A2 and A4 retained history | The owner creates a record and updates the guarded head. | Changing the request on the old key and removing an obsolete head preserve the committed versions. Repeating the accepted removal leaves one tombstone and both earlier versions. |
| A4 seal and publication | The owner registers a local object, closes and seals the case. | Changed bytes conflict. Verification before export returns missing and leaves the status unchanged. Publication and verification agree on the digest. Replays preserve the original call and transaction identities. |
| A4 generation transition | The destination operator imports the same package twice and repeats the two-site comparison. A fresh destination owner session activates the verified generation. A separate source session retires the sealed original. | The verification reports are identical. The destination advances once and reproduces the three historical revisions. The source reads back retired. Both final receipts survive repeat delivery. |

Run `focus` for the registry, service restart, transfer, lease and owner comparisons. The transfer observations carry three installation numbers in order of service startup. The first and third share the source database. The second uses the imported database. Compare counts only within a service lifetime. A refusal before dispatch can be observed by the client without yielding a member count. The report keeps these distinctions in its links and installed contrasts. Rehearsing the exercise does not authorize delivery.

## Admission and native scope

The explicit paired comparison uses the authorized original physical directory. The verifier requires the pinned root, manifest and two independent inventories before entry and across each invocation. Admission to the private baseline requires the unmodified external harness to accept both its integrity check and its admission case. A compatible pin check alone does not admit the baseline. The original baseline and four individually selected contrasts each historically exited 1 after the integrity check passed and admission failed. All later work, semantic contrast and story checks were unexecuted. The paired command requires those exact observed statuses for this comparison revision and rejects drift. A public-only run records the external status as unobserved. Historical results never supply current credit.

The direct comparison exercises the common declaration, mounted process and role contract through the installed Rust client, public job claims, typed result and producer links, retained evidence, retries, human decisions, interruptions and relocation. Two draft-only syntax differences are the human role reference on the approval route and the nested zero additional-cycle bound. The native paths check their supported declarations and compare the exact draft cases separately. A missing required acceptance declaration or projection still has to produce the expected native refusal. See the [consumer comparison record](../consumer-v1/README.md#current-installed-observations) for the earlier paired checks. Optional command receipts and additional generation scenarios retain separate dispositions.

Native issue 7 delivery requires a complete native ledger and both local observations. Upstream certification has an independent verdict. The paired command exits 3 on a completed, held comparison. Missing prerequisites or an unexpected comparison can stop it sooner. No external refusal becomes a pass. Issue 6 retains its own command and accounting.

## Reading a result

`members.json` fixes the reviewed discovery revision, signature, argument, success, guard and example digests. The independently maintained inventory lists the caller, operation path, fields, state predicates, expected effect and refusal family. Its member-by-member review companion is [Casefile v1](../../docs/specs/casefile-v1.md#members). `witnesses.tsv` enumerates exact provider test identities, including both lock orders, pending and completed deliveries, original receipt recovery, expiry, role changes and restore. For reverse lookup select the `assertion` in the `suite` target with `cargo test --locked --test TARGET NAME -- --exact`. Use the consumer [operation guide](../consumer-v1/README.md) for the corresponding public driver cases. Keep the issue 6 report and its frozen files separate.

A completed focus or public exercise prints one JSON object on standard output after cleanup. Both modes return zero for a completed exercise. A failed check or cleanup returns a nonzero status. The explicit paired delivery command also checks admission and qualification. It exits 3 after emitting a held comparison. A missing prerequisite or failed comparison can refuse earlier. Parse only a complete object, and require the appropriate exit status, selection, external admission and qualification before relying on a release verdict. The current release decision is **hold**.

Set `BPIM_CASEFILE_RECEIPTS=1` only on the synthetic public services owned by the launcher. The diagnostic stream contains the resolved static operation, final HTTP status, a closed synthetic slot and the type of reply. The server chooses the name from the compiled dispatch registry and the slot from the authenticated session. `public` is reserved for reflection. A principal outside the fixed exercise slots maps to `other`. No user-provided principal string or business argument becomes a label. A slot records which fixture called the service. The test still has to establish its effective authority on the relevant subject.

For each member, `http` groups observations by suite and installation. `observed` breaks each group down by slot, settlement and count. The first and second registry lifetimes use the same case store across a restart. A receipt means the command returned through guarded settlement with a transaction. Replaying that receipt can increment a count without committing again. Registry creation has its own settlement path. The other positive category is a read. A declared state conflict and a guard refusal both use HTTP 409. A transport rejection before settlement supplies no such marker. The five recorded readback contrasts identify the precise refusal and preserved state. The report keeps the other denials open where it lacks a matching observation.

The boundary projection checks the native operation mapping, seven setup or operator commands, profile declarations, 43 refusal entries with 42 distinct codes and the member contract rows against the reviewed documents. It keeps administrative prerequisites and unobserved behavior explicit. The public recovery command also requires two sets of targeted changed-receipt, duplicate-effect, duplicate-submission and changed-successor controls on relocated evidence. These followed the actual consumer receipt checks. The reconciliation controls separately alter copies of those observations and the proposed disposition. The title of a synthetic case serves as a per-run leakage marker. The projection must exclude it.

### Inspecting the case ledger

Run the projector from the delivery root. A public run has no private dependency. The focused exercise selects the registry and all three transfer lifetimes. It explicitly leaves every other unobserved item open. To check a completed report independently, save its sole standard output in a private temporary directory and pipe that object to the auditor from the same unchanged checkout.

```sh
bash conformance/casefile-v1/run focus >"$scratch/report.json"
node conformance/casefile-v1/audit.mjs <"$scratch/report.json"
```

The ledger joins each stable requirement to the service member, schema and profile, declared actor, object, guard, precondition, expected effect, contrasting input and invariant on readback. Read the positive and refusal settlements alongside the separately recorded provider result. The reference names a related Rust regression. Its suite result cannot establish an installed effect. The observation identifies a narrower checked fact on one installation. Each machine row distinguishes the prescribed contrast from actual dispatches. Treat a null readback, a missing role or an unexecuted profile as a gap.

The auditor reconstructs the per-service observations from the 65 independent links, rebuilds the rows and recounts the visible effects. Its controls delete every operation, observation, case, operator boundary and refusal entry in turn. They also change an actor, settlement, guard, published member revision, replay result, claimed verdict or admission. A successful audit means the projection is internally consistent. Run it only on the redacted object printed after the stores are removed. Never use it to issue a verdict from a saved report.

### Outstanding evidence

The gate stays on hold while required member-specific guard refusals, concurrent results and no-effect checks lack complete live joins. In particular, an installed success and a provider race assertion on separate stores do not identify one actor or one commit. The operator rows and optional profile policy stay visible. Native comparison and the exact recheck both need fresh evidence for local delivery. The external certification verdict is independent. Missing or changed inventories and an unsupported required capability stop the affected lane. The extension receives zero Core credit.
