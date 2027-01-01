# Issue 7 installed qualification

**Casefile v1.0.0 passed the native release gate on `a8c2168748a6f39d1bfa86a9f7208b377946190b`.** The [machine-readable record](qualification.json) binds the two installed exercises, two Core regressions, restart probes, upgrades and exclusions to that commit and tree. This evidence-only delivery follows the tested source. Use the tested commit for a rerun, since packaging and source stamps include the revision.

## Two fresh installations

| Selection | Installed outcome | Native gate | Release decision | Private inputs | Elapsed |
| --- | --- | --- | --- | --- | ---: |
| Public | Passed, exit 0 | Qualified | Hold | Unavailable by design | 2,353 s |
| Paired | Passed, exit 0 | Qualified | Qualified | Pinned and rechecked | 3,332 s |

The public program finished successfully while withholding the release decision. The paired invocation repeated the complete exercise and made the decision with its own local comparisons. Neither result borrows a call, read-back or restart from another installation. The times above come from the operator’s start and completion markers. They are observations on this host, not timeouts.

Both runs started from a clean detached checkout. I verified the provider and consumer against the tested commit, Git tree, all 1,011 tracked input hashes and the two lockfiles. The same crate bytes were copied during both live installations. Its Git identity names the tested source. I unpacked each retained package, checked its original manifest, lock and 144 original members against the source, and recomputed its normalized manifest hash. I then reconstructed each receipt identity from the package, 205 bound source files, 13 consumer fixtures, lockfiles, image ID and captured binaries. The two installation prefixes were distinct. All three executable hashes differed between the public and paired installations. Each matches its own receipt.

The operator retained both original audit cards, each generated from its own JSON after runner cleanup. Independent replays from the pinned source matched the saved cards byte for byte. Each audit rejected 447 inconsistent copies. The runner’s release path requires disposal of the owned provider storage and scratch directory before emitting its result. Both commands returned 0, wrote one complete JSON document, and left stderr empty. Cleanup here is attested by the runner’s release path. No database or live endpoint was retained for a later second inspection.

### What the installed programs demonstrated

Each arm recorded 65 positive operations, 61 negative cases, 65 local and 65 restored read-backs, five local refusal pairs and no missing ledger entries. The independent installed consumer ran 49 named scenarios. Its 65 no-effect contrasts comprised 60 typed conflicts and five malformed requests. The evidence records the same guard, evidence and history before and after each refusal, without a write transaction. The operation ledger binds 34 rows to installed decision tests and nine to installed custody. These subsets overlap the operation inventory.

The [criteria and witness table](../../casefile-v1/witnesses.tsv) and [operator guide](../../casefile-v1/README.md) define the fixture expectations. The JSON includes the observed test IDs, suites, named assertions and A1–A6 crosswalk for each installation. Criteria overlap. A single scenario covering multiple criteria is still a single test.

| Criterion | What was checked | Where to inspect |
| --- | --- | --- |
| A1 | Version admission, discovery and refusal before dispatch, registry and profile accounting | [Review](../../CASEFILE-REVIEW.md), [versioned contract](../../../docs/specs/casefile-v1.md), [native mapping](../../../docs/native-casefile.md), and the three A1 witnesses |
| A2 | Stable case and generation reads, authorized work, claim versus transfer, renewal, expiry, revision and restart behavior | A2 witnesses and the ten profile counts in each ledger |
| A3 | Worker and credential changes, actor recheck, blocker versus completion and competing human decisions under real locks | A3 witnesses, installed case custody and the independently named provider decision suite |
| A4 | Refusal without partial effects, cut and retry, authenticated archive, restore, install, activate and retire | A4 witnesses, five installed role contrasts, relocated read-backs and recovery controls |
| A5 | Ordinary roles, public view, history, membership and rotation restrictions, explicit consumer comparisons | A5 witnesses and the dedicated admission record below |
| A6 | Lost child start, held or replaced worker, unresolved and lost settlement, settlement order, producer, receipts, pending work and restore retry | Fifteen A6 witnesses and installed custody, delivery and recovery observations |

The runner separately reported **130 provider tests across ten suites in each installation**. I reconciled all ten paired diagnostic copies and nine public copies to their successful suite footers and case inventories. The operator’s periodic public archive copy is incomplete. It has 13 explicit success markers and ends during the 14th of 15 tests. The final public gate consumed the complete suite under serial execution and emitted all 15 names. The audit and its named assertions pass. The public snapshot alone cannot establish that footer. The record flags this gap and keeps each installation’s log digests separate.

### External admission and exclusions

The paired run verified the original 25-file and 13-input inventories and checked the exact input three times. The supplied baseline and four independent contrasts passed integrity and failed admission. The original harness exited 1. No external downstream work ran. The native comparison independently observed three restarts, three relocations and 12 controls. These are local synthetic observations. **No upstream certification, external credit, optional feature inference or Core credit follows from the extension.** The public run did not exercise the private material. The scoped comparison and earlier incomplete attempts are excluded from these verdicts.

## Independent regressions

Both Core runs used the same 1,011 inputs on the tested source and fresh short checkouts, in sequence. The first installation’s supplemental restart and teardown finished before B began. Both exited 0 from the unchanged [check script](../../../scripts/check). The packaged CLI, daemon and archive hashes agreed. The independent archive client and gate hashes differed by installation, and each was checked against its own proof. The isolated Postgres stores had distinct run labels. Each lane independently reported 163 passing Cargo tests, with upstream and the live predecessor deferred by the ordinary workspace pass. The installed gate ran the upstream client separately. The populated predecessor was exercised explicitly below.

| Check per Core lane | Verified result |
| --- | --- |
| Provider inventory | 23 resources and 15 restore cases, exact names, none ignored |
| Installed consumer | 46 operations, 1,096 requests, 288 effect comparisons, authenticated ledger read-back |
| Pinned kits | Read-only 26 passed and 8 excluded. Read-write 65 passed and 7 excluded. Both exited 0. |
| Core reconciliation | 3,371 source rows accounted for, 69 controls, no unresolved or section-4 outstanding entries |
| Writable selector supplement | 26 input checks and 18 transfer checks on a fresh scope. After restart, 3 and 2 on the same scope and database. |
| Lifecycle | Installed daemon identity, new process after restart, old listener gone, durable version chain, PostgreSQL read-back, no surviving owned service or store |

The Core package still records the two inherited standard-library query limitations. The qualification inventory records eight additional provider names while retaining all 30 historical names. The frozen check script, baseline and all 83 prior issue-6 result files match the afc1312 baseline. The historical pair verifier was rerun. These regressions give no extension or external credit.

The upgraded provider used the real v5 daemon built from Git archive `afc1312`. All three upgrade cases passed, including the normally ignored live predecessor, with zero ignored. The predecessor wire and function guard and rollback-safe upgrade were checked separately. Two casefile negotiation and registry tests passed as a further control. See the named test results, build hashes and predecessor archive digest in `upgrade`.

## Independent rerun

1. Use a **new detached checkout** at the source commit, a private scratch directory outside the tracked tree, an empty build directory, the versions in the JSON and the prescribed local PostgreSQL 16 image. Preload the locked provider and consumer dependencies and the locked upstream and Node archives per [Core instructions](../issue-6/INSTALLED.md). Verify the tracked checksum manifest and frozen baseline before testing. Use separate fresh build and installation roots. Bind only unused loopback ports. Use disposable storage, synthetic identities, restricted application and operator roles, and owner-scoped cleanup. Do not inherit service settings or credentials from a running provider.
2. Run the following modes in order. Use the original authorized physical directory in read-only mode. Its relative location is pinned against the checkout parent. A nested clone under a different parent can fail closed even with identical bytes. Do not copy fixtures or adjust the pin. Redirect raw output to mode-0600 files under the private directory. Compare the command exit, cleanup and qualification fields as well as the auditor’s return code. Public success with a hold is expected. A diagnostic-only comparison is insufficient.

```sh
umask 077
export CASEFILE_OFFLINE_BUILD=1 CASEFILE_TEST_PORT=29321
bash conformance/casefile-v1/run public >"$scratch/public.json"
node conformance/casefile-v1/audit.mjs <"$scratch/public.json"
bash conformance/casefile-v1/run paired "$CONTRACT_INPUTS" >"$scratch/paired.json"
node conformance/casefile-v1/audit.mjs <"$scratch/paired.json"
```

The command packages the current revision offline, extracts it, installs the daemon and CLI, copies the locked consumer to a separate prefix and rewrites only its path dependency to the extracted package. Record the package archive and three executable digests before cleanup. Use a new database and installation for each mode. Each test store is disposed through the runner’s private engine. Do not reuse a surviving container, credential or scope. Compare receipt fields within that run. Never transplant observed effects or installed identities into a new run.

**Core pair.** For Core A, then Core B, run `CARGO_NET_OFFLINE=true bash scripts/check --qualification` on clean, short, separate checkouts. Retain the private installed binaries before cleanup and verify byte equality to that prefix. Use a fresh database, synthetic local owner and a writable selector-enabled scope per installation. Follow [the restart sequence](../issue-6/INSTALLED.md) using the same installed daemon, database, scope and policy on each side of the stop. Check real executable identity before and after, wait for the old process to exit, confirm a new PID, and run both scripts in each phase. Verify both client counts and stop only the owned services before starting B. The JSON lists the concrete scripts and phases.
**Upgrade.** For v5, extract the baseline and current archives separately with `git archive --format=tar`. Build the predecessor in its own clean directory and use a short, private `TMPDIR` for PostgreSQL sockets. Set `BPIM_TEST_V5_BINARY` to the absolute predecessor executable and run the serial commands in `invocations.predecessor` from the current archive. Check all named passes, the live case, ignored counts and label-scoped cleanup. Run `node conformance/results/issue-6/confirm-pair.mjs` without regenerating issue-6 inputs or results.

## Evidence handling

[qualification.json](qualification.json) contains the sanitized installed results, comparison, exclusions, commands, tools and checksums. Digests refer to the immutable raw artifacts before redaction. The raw gate bodies, provider snapshots, case and database observations, driver diagnostics, local inventory output, package and binaries stay in the operator-controlled store. No credentials, input paths, database strings or private fixture bytes are part of this delivery. To check retained originals, run [verify.mjs](verify.mjs) from a clean checkout with the private receipt directories available. The script uses the tested Git object, not the current documentation commit, and fails on substitutions. It requires no active service or new installation.

### Replay the retained receipts

Use a clean checkout at the exact source commit, with the delivery checkout and both restricted directories supplied by your operator. Run from the source root. Keep the result directory outside that checkout. The two directory arguments identify independent sets of original bytes, not new build locations.

    node "$DELIVERY/conformance/results/issue-7/verify.mjs" "$EXTENSION_RECEIPTS" "$CORE_RECEIPTS"

For the first argument supply the folder containing the operator's public and paired reports, audit cards, input list, command wrapper, package copies and diagnostics. For the second supply the matched Core pair with its digest index, phase-specific receipts, predecessor executable and notices. Expect one verification message and exit 0. Missing files, mismatched object trees or changed installed bytes stop the replay. This command verifies the supplied archives against the checked-in record. It does not regenerate the verdict from new database state. The recorded audit SHA-256 values refer to the original card bytes, including their trailing newline.
