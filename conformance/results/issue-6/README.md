# Issue 6 candidate review

[The installed reassessment](REASSESSMENT.md) supersedes this candidate. These earlier counts and raw receipts describe only the source below.

**Withheld.** The two clean invocations of `scripts/check --qualification` each exited 1 at the requirement review. Both reached the installed provider checks, inventory equality and negative controls. Neither produced a release pass. The repaired verifier counts a restore test whose child harnesses print between the label and `ok`. An earlier attempt stopped in that parser. It contributes no release credit.

Each run used a fresh installation, loopback service, owned database and build root. Cargo reported 71 workspace passes and one ignored live entry point. Both distribution reruns passed four tests each. Three upstream requirements tests passed and the installed run executed the ignored entry point successfully. The installed reruns required 30 exact resource and restore test labels in addition to the installed gate. Both runs removed their private test trees. The public Node example was also exercised against a fresh ordinary scope and returned all eight installed members.

The source under test is `930096d31db75eb7b546b06a7be2164dec200874`, tree `eeffe25db52ea868fab24740adbdc355e5e8f7a2`. Check out that commit to repeat the command. The evidence and guide commit follows the test commit. See [how to reproduce and read these files](../../QUALIFICATION.md), [the pin and adapter](../../README.md) and [the full inventory](../../matrix.tsv). The two directories preserve actual kit and gate output separately from independent assertion review. The first machine report is [run A](a/summary.json) and the second is [run B](b/summary.json). Each [identity](a/identity.json) identifies its own built daemon, external consumer and adapted Rust executable. Rebuilds under different target roots can produce different bytes. All seven non-identity files matched byte for byte. The daemon and adapted gate hashes matched. Only the independently compiled downstream client binary digest differed between identities.

## Results per run

| Check | Recorded result |
|---|---|
| Adapted gate | 78 registrations, 78 upstream passes, 0 failed, 0 omitted |
| Claim-bearing cases | 45 observed with live claims. Every one of 11 operations and 35 operation-specific fault slots has a matching upstream observation and separate client assertion |
| Other gate cases | 27 wire cases without denominator credit, five discovery-only callbacks with local probes, one static vocabulary check |
| Read-only kit | 34 obligations, 26 passed, eight inapplicable, zero failures, exit 0 |
| Read-write kit | 72 obligations, 65 passed, seven inapplicable, zero failures, exit 0 |
| Supplementary client | 47 capability and registry exchanges on four scopes plus 177 exchanges in ten scenarios with 64 named checks |
| Installed phase | 17 resource and 13 restore tests, including both protected lifecycle scenarios. Daemon restart, application-role SQL readback, listener loss and no-database rejection verified |
| Negative controls | Both dead and wrong origins yielded zero provider credit. Input, case and kit controls passed. All 26 additional evidence mutations were rejected |

Read the [wire receipts](a/receipts.json) together with [the raw verdicts](a/results.json). The 27 registrations without new claims include schema-bearing HTTP replies, guard and media checks and member binding. Their direct verdicts stay visible even when a registration asserts no additional surface. The source-only problem list never ran a request. Nine upstream reference or harness entries, 62 static or harness entries and the single adapted registration account for 72 suite keys. They provide zero additional provider results.

### Applicability and special observations

| Original registration | Disposition |
|---|---|
| Filtered enumerate refused | One discovery read. The typed client can refuse locally. Direct HTTP checks `has(body.text)` on ordinary, checks all returned bodies, includes the seeded match, excludes the nonmatch, and rejects a malformed condition while preserving the feed. |
| Advertises what it forwards | Ordinary reports supported conditions and sorting. Catalog comparisons and structured query, invalid projection and compact-filter diagnostics exercise the limits. |
| Capability surface shape | Compare the observed operation set, numeric bounds, storage and version policy and every installed operation representation to the frozen profile. |
| Capabilities representation | Anonymous typed intrinsic resource, ETag and 304, refusal of a pin and revisions. |
| Every spec-required caps field | Four entire observed bodies compared to the reviewed trees. Any added or missing feature breaks the contract. This checks the advertised shape; behavior remains separately reviewed. |

Both kit profiles retain the original exclusions. The reader lacks aliases, six optional library members and live SSE. The writer lacks four alias features and projected export resumption. The other two writer exclusions retain separate bounded-prefix import and shared-transaction proofs. See the command's [review](a/review.tsv) for the exact reason and key of every exclusion. The ordinary history-restore refusal does not earn positive restoration credit. The writer advertises history restore, its kit exercises import, and the installed history scenarios compare revisions, lineage, counts and rollback. Native Issue handlers and reflection use actual installed paths. Shared observations, including three reader checks that only read capabilities and eight callbacks with no new observations, receive no dedicated traffic credit.

## Remaining review

The same 3,371 keys per run yield 238 covered, 7 supplementary, 104 excluded, 72 harness, one static, 11 shared and **2,938 open**. The unresolved total counts overlapping obligations and type fragments, not distinct failed tests. Among the open rows, 68 are required, 2,767 conditional, 97 HTTP binding and six historical. The 11 shared checks also block the verdict. The join key preserves the original source, profile, applicability condition and behavior in the matrix. Review links to prior phase tables are candidate evidence only. Of the open rows, 173 have one or more such leads.

| Requirement family | All | Open | Work needed |
|---|---:|---:|---|
| Core | 1,154 | 1,146 | Review each parent and clause separately, including hidden versus missing, equality/no-change, alias applicability and import effects |
| Section 4 | 35 | 35 | Prove each model guarantee and effect, including the immutable principal, cause, transaction and single event per committed revision. Use independent ledger and crash comparisons for properties HTTP cannot establish |
| HTTP binding | 101 | 97 | Bind negotiation, refusal ordering, framing, validators, replay and security headers to exact assertions |
| Parameters and success responses | 59 | 59 | Validate each location, input boundary and returned shape against the source, including omitted and invalid variants |
| Operations and route slots | 57 | 0 | Retain all observed codes with their independent counterparts |
| Problems | 19 | 2 | Resolve applicability or induce `rate-limited` and `temporarily-unavailable` with unchanged-state checks |
| Historical reflection | 6 | 6 | Review old argument and result spelling against the live reflector at this pin |
| Generated schemas | 1,133 | 1,133 | Record applicability and exercised valid and invalid instances per nested rule. Generated schemas alone give no credit |
| Issue rules, declarations and standard library | 432 | 432 | Match installed types, conditional clauses and refusal contracts individually |
| Arguments, returns and operations | 119 | 28 | Finish named argument and result checks for the six upstream members present on the writer. There are 91 excluded keys for absent members |
| Suite, direct cases and kit IDs | 256 | 0 | Keep harness, static, shared, excluded and supplemental dispositions separate. Resolve the 11 shared observations before a positive claim |

The first review queue consists of 58 required Core keys and ten required Section 4 keys. Start with `core/scope-three-forms`, `core/rev-opaque`, `core/digest-is-rev`, `core/show-hidden-reads-as-missing` and `section4/1`. Trace each cited claim to an executed assertion and the independent state comparison. Narrow each conditional row to the observed fixture or document the exact unmet precondition. Record failed effects, retry, database and post-restart controls where applicable, then rerun twice at the reviewed source. This report withholds the broad compatibility claim even though the installed scenarios and upstream eligible cases succeeded.
