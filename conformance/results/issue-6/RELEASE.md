# Issue 6 installed release assessment

**Qualification withheld.** Source `321c67d4309268e6850eb9e241d8229771f8529f` and tree `f624cf23bdd5bbb527daac970812b7877192c038` identify the tested implementation independently of this report. Both clean invocations of `scripts/check --qualification` reached the decision and exited 1. The upstream gates and package runs passed on the installed service. Two required Core assertions, other undecided predicates and a pinned vocabulary conflict still block release.

## Provider changes and limits

The prior review exposed an import acknowledgement whose deferred tail used an object where the generated protocol requires the unit string. The updated provider and installed client check every deferred tail record, then resume the bounded import and compare effects on replay. A stored runtime failure returned an unregistered problem code and an unconditional 500. The installed fixture now emits the registered temporary-unavailability problem, 503 and delay advice. The test distinguishes this terminal fault from a 409 domain refusal, protocol problems and a successful result.

Reflection also exposed an omitted optional `stdlib/query` parameter. The service now reflects `select`, validates it and projects after filtering, ordering and limiting. The client compares a two-record projection with the complete same-id results. It also submits a malformed selector. The installed query implementation refuses expansion and profiles without selection reject the feature. No unrestricted traversal claim follows.

**Observed protocol conflict.** Independent requests `client#219` and `client#220` returned `query-capability-unsupported` (422) and `malformed-query` (400). The package definition at lines 186, 248, 257 and 277 and the read kit expect these package faults. The pinned Core schema for `ProblemCode` rejects them. The client checks their exact code and status, proves the generated rejection, and records each as a discrepancy. The pin, adapter and package assertions retain their original meanings. Resolve the vocabulary at the binding before claiming that every problem conforms. Both discrepancies independently prevent the command from returning success.

## Required Core reconciliation

The previous review had 13 open required keys. The new probes pair observer and owner requests, compare resource and feed state on refusal, exercise local and foreign authorities, nest links at both ends, inspect every reflected signature and check the projected import boundary before and after acceptance. The continuation probe compares each response page with a complete independent read. The local dispatch test names a controlled loopback receiver, tries to register it through five forbidden fields, checks authentication and the credential envelope, and requires zero connections. The closed implementation registry and the role boundary supply the provider-side part of this check.

The reader tests mutate actual principal and reply envelopes with future tags, require preserved unknown values and reject broken known arms. These are reader obligations. We observed the current arms on the service. Served authority checks include a relative input resolved on show, enumerate, revisions, export and changes. No named nested type reference or type member appeared in this installed catalog. The type-reference finding is limited to the served cases. A registry that serves a nested destination needs a separate inheritance and cross-scope normalization check.

Two required keys remain open on both installations.

- **`core/duration-iso8601`** has reader controls and no typed duration on the recorded wire. Establish a real typed producer, check exact uppercase grammar and contrast invalid encodings. Timestamps cannot establish that assertion.
- **`core/relationship-type-inherited-modifiers`** has live edges, historical revisions and endpoint restrictions. The reflection result for types is empty. A qualifying case needs a relationship descriptor chain, parent markers, inherited graph and uniqueness behavior, and an incompatible refinement refusal. Current evidence cannot tell whether all required semantics hold.

The remaining required rows are keyed independently. Each numbered clause retains its own disposition, even when the broader rule has sufficient evidence for this installation. Section 4 has no remaining undecided keys. Discovery fixes storage, identity and version predicates. Every scope offers changes. The delivery and consistent-export findings cite change ordinals, transaction readback and a concurrent export race. Inactive deletion and feed alternatives receive zero behavioral credit.

## How to audit a row

Read [the disposition index](dispositions.tsv) with [the frozen matrix](../../matrix.tsv). `source` identifies the original text or pointer. `predicate` is the source condition. `prior` records the earlier reassessment and `decision` is the new review result. `nextCheckOrRationale` identifies an unresolved contrast or the reason for an existing ruling. Each key has one row. An action in the index is work still required, never a claim that an untested behavior fails.

`client#N` is one-based in `results.json` under `extra`, first the four `profiles` in recorded order, then the `evidence` scenarios in recorded order, each in capture order. A named scenario with `#m-n` uses one-based local positions. The separate kit and gate observations use `receipts.json`. The first three representative structural sites per generated key are retained where available. Stream checks consume each record and track the enclosing exchange. Input traversal covers successful typed JSON writes and calls. Negative inputs deliberately sent by the client have their own refusal checks. The local walker implements the encountered generated subset. It does not certify the generator or all possible values.

An active type or field can have a shape witness and still need a check against a separate source of truth. For example, an exported ordinal requires comparison with the feed. A valid integer alone cannot supply that proof. An absent operation signature is classified only after matching its defining block to an operation missing from every live registry. An issue resource or shared package type can still have other producers. Those predicates remain under review.

## Per-run balance

Both runs consumed revision `8d9cab6765af898f67e88cd91fd2e09aa3767eaa`. Run A started 2026-12-30T23:56:54Z and ended 2026-12-31T00:00:46Z. Run B started 2026-12-31T00:00:46Z and ended 2026-12-31T00:04:39Z. Each run used a distinct private build, install prefix, listener and database fixture. Restricted application-role reads and listener cleanup passed. Eight of nine report payloads agree byte for byte. Only `identity.json` differs, at the external consumer binary digest. The installed daemon and gate hashes match. The cause of the consumer hash difference is unverified.


| Evidence | Recorded on each installation |
|---|---|
| Distribution | 83 passing test outcomes across nested commands, including the explicit ignored-target invocation. Two distribution passes, clean consumer and restricted database lifecycle. |
| Adapted gate | 78 raw passes. Of those, 45 carry live claims and 27 ran without a claim. Five discovery callbacks retain separate supplements. One case is source-only. |
| Read-only kit | 26 pass, 8 upstream exclusions, exit 0 |
| Read-write kit | 65 pass, 7 upstream exclusions, exit 0 |
| Operational denominator | All 11 routes and 46 operation keys have direct receipts. The latter comprise 11 successes and 35 specified fault cases. |
| Public client | 47 discovery captures and 755 requests in 26 scenarios with 186 named checks, for 802 exchanges. |
| Storage | 289 observations on the controlled scope, including the initial empty state. 288 effects compared. The installed run also records 17 resource and 13 restore guards in `tests.txt`. |
| Review | 3,371 keys. 398 covered, 18 supplements, 252 excluded, 72 harness, 1 static, 2,630 open. |

The kits retain their original 15 non-applicability results. Eleven shared callbacks have independent checks. Two fixture exclusions have supplements on bounded import and joint changes. The five discovery-only gate callbacks also have supplements. No excluded row, static check, harness case or kit exit establishes a provider behavior on its own.

The [adaptation and fixture account](REASSESSMENT.md#credit-boundaries) and the [provider handoff](../../HANDOFF.md) describe the registration changes and implementation carriers. The upstream kit runs against newly provisioned scopes. Its history fixture has a negative contrast on the restricted scope, where the same archive is refused with the prior feed intact. The writer accepts the two pinned records and an ordinal replay with no new changes. The bounded import and ordinary joint commit probes run separately from the kit. The reader offers three operations and the writer offers eight. Registry tests classify missing commands by exact package and member, with the case fixture restricted to the selected ordinary-scope operations.

[Review A](release-a/review.tsv) and [review B](release-b/review.tsv) retain the citations and status of each matrix entry. [Raw client and kit observations](release-a/results.json), [adapted registrations](release-a/receipts.json), [profile-specific statuses](release-a/states.tsv), [restart controls](release-a/process.json) and [ordered cut digests](release-a/checksums.json) supply the separate observations. The command captures the complete input pin, distribution trees and runtime versions in each identity. Repeat the [pin advancement procedure](../../README.md#inventory-and-pin-advancement) for any upstream change.

The change from the reassessment is 64 newly supported findings and 140 additional exclusions. The 140 exclusions consist of 89 operation-specific declarations, 44 alias clauses, three unused shapes and four inactive Section 4 predicates. The 44 negative mutations include deleted representation evidence, lost projection refusals, credential controls, reader mutations, a concealed package discrepancy and a missing catalog partition. The live checks include a missing database and wrong or unavailable subjects. The process receipt ties the installed executable to a newly started listener and a durable prior write after restart with application-role readback.

## Outstanding decisions

| Disposition on an open row | Count | Meaning |
|---|---:|---|
| `observed-contract-conflict` | 4 | Two returned codes affect four stdlib source clauses. Reconcile the schemas and package binding before replay. |
| `evidence` | 1,087 | Needs an independent positive or refusal comparison or a narrower cited clause. Two required keys are in this group. |
| `predicate-review` | 1,110 | Identify an installed consumer or prove the trigger inactive. This includes 675 package schema entries, 210 declarations, 126 Core fragments, 75 stdlib clauses and 24 Issue clauses. |
| `shape-only` | 235 | Transmitted structure observed, exact semantic assertion outstanding. |
| `no-structural-witness` | 188 | No qualifying occurrence in the client traversal. Supply a producer and contrast, or establish inapplicability. |
| `pin-history` | 6 | Legacy reflection registrations still need an explicit comparison with the current pin. |

The same 2,630 keys comprise 2 required, 2,528 conditional, 94 binding and 6 historical entries. The 267 live schema sites overlap semantic findings and reviewed annotations. Adding them to the behavioral total would double count. The two package codes are the confirmed generated-schema conflicts. The unresolved rows give the next test or applicability decision for each separate clause. They do not estimate the number of defects.

## Reproduce and verify

Run `scripts/check --qualification` sequentially twice at the source above, with the prerequisites in [the qualification guide](../../QUALIFICATION.md). Keep both exit statuses and private logs. Each invocation names its own evidence directory. Compare `identity.json` against the source, tree, archive revision, adapter, manifests, binaries, runtime versions, database image and input digests. The [run comparison](release-comparison.json) retains the two UTC intervals and hashes of every public payload. [Installation A](release-a/summary.json) and [installation B](release-b/summary.json) have separate verdicts and controls.

From the report checkout, run the following read-only check. It reconstructs every disposition against each review and the prior assessment, verifies the archived file hashes, checks the observed problem codes and compares both reconstructed indexes byte for byte.

```sh
node conformance/results/issue-6/dispositions.mjs
```

The first integration attempt at `8795177` stopped during report writing. A review sentence contained a token-related word that triggered the redaction guard. The failed invocation produced only a partial directory. The replacement commit changed that sentence and retained the guard. Neither partial data nor diagnostic logs are included in the two reviewed runs. The [earlier reassessment](REASSESSMENT.md) and original [candidate review](README.md) refer to their own named source trees.
