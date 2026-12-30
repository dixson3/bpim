# Issue 6 provider handoff

The immutable baseline exercises the native Rust service before the provider changes. The test target reports successful fixture execution. The qualification command exits 1. `--baseline` and `--controls` each have their own success criteria. Run from the repository root. The pin, tools, SQL cluster, service and kit staging are shared across the issue sequence through `conformance/run`.

## Baseline evidence

- All 78 registrations returned a result. Of the 77 HTTP registrations, 43 stopped at typed discovery and 34 failed a transport or assertion check. The remaining registration inspected the subject's problem-code vocabulary without HTTP. The three cases with special fixture requirements are included in those failures.
- The service received 80 gate requests. Capabilities returned 404 on all 47 attempts. The six remaining GETs returned 400. All 27 mutation and call attempts returned 405. Client receipts matched the router log in order, including method, normalized operation and response status. Zero of the 46 denominator rows have a successful assertion with a matching observation.
- The read-only kit exited 3. Of 34 rows, three failed, 24 could not run, five reported inapplicability, one reported a harness error and one returned a raw pass. `core.live` cannot inspect a live stream after discovery has failed. The read-write kit exited 1. Of 72 rows, one failed discovery, 70 could not run and one returned a raw pass. Both raw passes are uncredited. The dead and wrong-scope probes show how a status check alone can succeed against a missing provider.
- `baseline/results.json` preserves exact labels, variants through the case join, each status sequence, profile exit codes and controls. `baseline/states.tsv` is the gap ledger. `matrix.tsv` contains 3,371 source, behavior, suite and probe rows. Clause and parent rows, operation and route rows, and case and suite registrations overlap. Use each population's own denominator.

## Resources

See [resource evidence](RESOURCES.md) for the ordinary scope fixture, actual test keys, transaction interfaces and outstanding gate cases. The frozen baseline predates this implementation. Run the default qualification for the current provider.

## History

Rerun `conformance/run --case 'page envelope + walk'` and `conformance/run --case 'changes + negotiation'` after resource writes work. Inspect the original assertions in `.h/original-gate.rs`. They exercise two retained commits, snapshot eviction after two newer walks, invalid versus expired cursors and resume semantics. Provision the bounded model through native settings. Preserve the use of one ordinary scope for the sequential gate, including commits from earlier cases. Add independent replay, concurrent snapshot, restart and transfer checks and connect them to the `section4/`, `op/`, `binding/` and `core/` evidence keys. Keep storage inspection alongside wire evidence where the matrix calls for it.

## Calls

Use `rg '^gate/' conformance/matrix.tsv | cut -f1,3 | rg 'call|reflect|operation'` for registered labels and fixture variants. Check the generated package declarations and callable catalogs before installing any operation used by the kits. The read-write profile uses the concrete Issue payload in `subject.json`. Select the native type path and authority, computed pointers and callable from the real scope's published model when available. Test an authorized operation, malformed envelopes, named arguments, erased and missing targets, declared failure, lost replies, and cross-scope attempts against native storage. The legacy reflect fixture is a compatibility census with a separate denominator. Keep it out of current protocol discovery credit.

## Release

Run `conformance/run --controls` and a fresh `conformance/run` after integration. Compare `.h/results.json` with `baseline/results.json`, retain `.h/environment`, and publish sanitized current evidence separately. Join `matrix.tsv` to fresh states by key and require a unique assertion, cited behavior and receipt for each credited requirement. Required eligibility depends on the selected profile, advertised models, pack installations and refusal behavior. Resolve independent evidence gaps, the restricted and bounded fixture checks, status and zero-row assertions, and kit errors or skips before eligibility. Check in a reviewed release verdict and test it against the negative controls. The baseline intentionally keeps independent rows open. `scripts/check` and `scripts/postgres` still need short, worktree-local temporary paths during release integration. Verify the packaged crate and archive independently of `.h`.
