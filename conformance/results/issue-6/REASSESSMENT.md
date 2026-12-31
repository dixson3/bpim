# Issue 6 installed wire reassessment

**Release withheld.** Test source `36945776e1af67b5002b70b95a2cd09c324505ce` on the delivery branch, tree `70cef4c15a8288eb4123c5d48210b38e37324d27`. The evidence commit is subsequent. Use a fresh checkout of the tested commit to reproduce the binary inputs. [Prerequisites and independent client](../../QUALIFICATION.md) · [full inventory](../../matrix.tsv) · [first assessment](README.md) · [run A](retry-a/summary.json) · [run B](retry-b/summary.json).

```sh
scripts/check --qualification
```

Both clean invocations exited 1 at review. All eligible upstream assertions passed. The command withheld the release for missing obligation-level proofs. Run A lasted 227 seconds and run B lasted 222 seconds. The two invocations used separate package extractions, build directories, processes, listeners, application roles in new PostgreSQL clusters, scope identities and installation prefixes. Each completed the full distribution path including formatting, Clippy with a locked graph, workspace tests, a release build, packaging, clean install, the database helper, external consumer and two distribution checks. Each repeated all 30 named installed-phase tests, exercised both real controls and the negative register, and removed its temporary tree. Seven out of eight evidence files matched byte for byte. Both installed daemons and both adapted Rust gate executables matched by SHA-256. The clean external consumer builds had different hashes. [The comparison manifest](comparison.json) records every digest, UTC boundary and exit.

## Counts for each invocation

| Population | Denominator | Disposition |
|---|---:|---|
| Direct gate | 78 | 78 raw passes, 0 failed, 0 omitted. 45 live claim-bearing rows, 27 live zero-claim cases, 5 capability-only callbacks with separate supplements and one source check |
| Routes and operation slots | 57 | Eleven methods and paths, eleven primitive successes and 35 specified fault entries. Each slot retains the upstream receipt and matching client assertion. The 409 domain outcome of call is separate from a transport Problem |
| Read-only kit | 34 | 26 pass, 8 N/A, 0 failures, exit 0 |
| Read-write kit | 72 | 65 pass, 7 N/A, 0 failures, exit 0 |
| Scenarios and registry reads | 481 | Four profiles with 47 profile receipts plus 434 requests in 18 scenarios. Every request has an exact expected status and an installed comparison. There are 131 named postconditions |
| Physical observation | 289 | One empty initial cut plus 288 subsequent cut comparisons for the assertion scope. Each snapshot uses the application role. Other scopes have their own HTTP and test effects |
| Inventory | 3,371 | 334 covered, 18 supplements, 112 excluded, 72 harness, 1 static and **2,834 open** |

The review's state is independent of the original statuses. `supplement` preserves the five gate discovery observations, eleven shared kit checks and two upstream fixture exclusions. All eleven now have explicit assertion ranges or discovery inputs. No progress callback receives a new synthetic wire event. The status accumulator reruns the pinned operation/status extraction over the writer register, rejects out-of-register statuses and requires representative create, read, conditional write, import and dispatch faults. Shared kit elements include three capability-only callbacks and eight checks reusing prior inputs. See the [individual shared checks](../../evidence.mjs), the `sharedInputs` client in [guarantees.mjs](../../guarantees.mjs), and [raw upstream receipts](retry-a/receipts.json).

The kits retain 15 original non-applicability decisions, of which 13 remain exclusions. The client separately verifies the bounded import window and the shared transaction fixture. Identical history data receives a refusal with an unchanged feed and missing head on a current-only scope. The writer restores both precise pins and preserves the ledger on ordinal replay. It then restores create, edit and tombstone in order, reads the pinned null-body tombstone, and checks an unrelated head. Current-state import retires the corresponding id without replacing a neighbor. The source's typed operation bodies have backing implementations and the client compares installed descriptors, argument binding, outcome arms and observable effects. Uninstalled operations earn no package credit. The identity and history alternatives and alias rows have named applicability reasons in `review.tsv`.

## Recheck the evidence

Use the clean code revision above for the two installed runs. Keep the report checkout for this offline comparison. From the report checkout root, the following example verifies every saved digest and compares the two assessments without contacting a service. It uses the staged Node executable. Verify the build-role credentials and scope policy independently when doing a new live run.

```sh
.h/node --input-type=module <<'JS'
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const root='conformance/results/issue-6/';
const record=JSON.parse(readFileSync(root+'comparison.json'));
assert.equal(record.release,false);
assert.equal(record.assessments.length,2);
for (const [index,test] of record.assessments.entries()) {
  const dir=root+(index?'retry-b/':'retry-a/');
  for (const [name,expected] of Object.entries(test.payload)) {
    const bytes=readFileSync(dir+name);
    assert.equal(createHash('sha256').update(bytes).digest('hex'),expected,name);
  }
  const identity=JSON.parse(readFileSync(dir+'identity.json'));
  assert.equal(identity.source,record.source);
  assert.equal(identity.tree,record.tree);
  const report=JSON.parse(readFileSync(dir+'summary.json'));
  assert.equal(report.passed,false);
  assert.equal(report.required.length,13);
  assert.equal(report.counts.open,2834);
  assert.equal(report.total,Object.values(report.counts).reduce((x,y)=>x+y,0));
  console.log(test.key,test.status,report.required.length,report.counts.open);
}
JS
```

For each run use its own `review.tsv`. Join on `key` with the matrix and look at `profile`, `applicability`, `proof` and `reason`. The raw states remain separate. To replay named proofs, find the matching `extra.evidence` scenario in `results.json`, take its one-based capture range, and follow each `cut` to the observation array. The claimed property comes from the executed comparisons in the source at the recorded revision. A plain receipt only establishes a request and its observed status. Signed package provenance, mutual authentication or a stable external build path are outside these tests.

## Ledger witness

The independent client takes a sequence-numbered checkpoint around each request on the designated assertion scope. The native test reads one consistent PostgreSQL snapshot through the application role, separately from the daemon pool. It keeps row data in process memory and sends only an ordinal handshake. Each [cut record](retry-a/checksums.json) reports whether the full rows changed and five counts in order, commits, versions, heads, effects and receipts. Entry zero is the initial cut. `cut` in the scenario capture indexes the after state. The preceding entry is its before state. No digest of private principals, credentials, bodies or scopes is required.

[effects.mjs](../../effects.mjs) names the exact expected changes by scenario and exchange. An unlisted exchange on this fixture requires equal rows and counts. A snapshot allocation can add a receipt while leaving commits and resources unchanged. An unsafe domain refusal can frame an empty transaction. The two assignments and cascades require two resource effects in one commit. The prefix and resume admit 127 and four actual resources, respectively. The cut controls reject a missing observation, fabricated rollback, changed contents under equal counts, a mutation after a refusal and a head without a durable effect.

[ledger.rs](../../../tests/conformance/ledger.rs) verifies append-only old versions, commits and effects, predecessor links, head revisions and a one-to-one correspondence between committed versions and effects. The observer independently decodes the full HTTP feed independently and matches ordered subjects, transaction, cause and kind against SQL. HTTP can demonstrate an observable feed and representations. Only the independent restricted-role readback establishes the internal row counts and stored values. The read-only kit also interrupts the actual installed process with its own restart hook. The test reaps it, verifies listener loss, identifies the relaunched executable and compares a separate stored marker through HTTP and SQL. Both protected lifecycle tests remain in the exact installed test list.

### Remaining applicability and assertion workload

| Matrix applicability | Total | Still open | Reading of this state |
|---|---:|---:|---|
| Required | 96 | 13 | 81 assertion decisions. Two alias laws have a fixture-specific exclusion because none of the four active discoveries exposes aliases. Neither exclusion is positive behavior credit |
| Conditional | 2,912 | 2,721 | Check the predicate against a named document, actual registry or execution precondition. An unevaluated condition blocks the decision |
| Binding | 101 | 94 | Individual HTTP paragraphs require their own assertions even if the operation succeeded |
| Historical | 6 | 6 | Resolve the old reflection contracts by comparing their pinned forms with the supported registry |
| Cases, static source, references and harness | 256 | 0 | Retain the original result and the review class as separate attributes |

The other families reconcile as follows, with 1,082 open Core keys, ten Section 4 keys, 94 HTTP rows, 48 inputs, 11 replies, two problems, six historical entries, 1,121 schema fragments, 24 Issue rules, 300 declarations, 16 arguments, six returns, six call entries and 108 library rules. There are 122 open rows with leads in earlier phase tables. A typed reference is a starting point for comparison. The external declaration, alias, package and profile conditions still need a per-child determination. Rate limiting and temporary service failure are the two missing vocabulary demonstrations.

### Section 4 conditions

Every installed ordinary discovery declares permanent identifiers, versioned resources and revisions. All ordinary scopes retain the changes primitive with SSE disabled. SQL and HTTP agree on this run's feed, including a safe query with no resource commit, an unsafe call with no entity changes, refusal, causal multi-resource effects, retry and cascade. These observations do not settle feed completeness through every restoration and retention boundary. Section 4 keys `11`, `11/1`, `11/2` and `11/3` still require an explicit retention and replication proof and conditional decisions for absent feeds. Key `12` needs the precise post-cut cursor and export combination with concurrent and historical inputs. Keys `4/1`, `5`, `5/2`, `14` and `14/5` retain storage, revision and retirement alternative reviews. The SQL proof concerns one ordinary scope and is scoped to its observed prefix. It does not establish database survival after storage destruction, downstream receiver behavior or every aspect of atomic visibility under concurrency.

## Credit boundaries

The 334 covered rows comprise 72 gate cases, 80 kit checks with delimited inputs, 46 positive and fault slots, 11 method and route bindings, 17 problem entries, 66 Core keys, 23 Section 4 keys, seven HTTP clauses and 12 fields. An individual covered key means the scenario checks the recorded clause on its specified fixtures. It does not settle the entire normative parent, every conditional branch of a generated record, another fixture or a package. The 18 supplemental rows preserve upstream limitations. The harness and static checks give zero wire credit. A profile exclusion can be reopened by discovery or catalog drift. The additional observations moved 55 of the 68 previously unresolved required keys to direct evidence and left the other 13 open. The absence of the optional alias overlay accounts for the same two baseline exclusions. Core and Section 4 now have 81 covered required entries, two excluded and 13 open.

The permanent-identity scenario compares a no-change PUT with a changed replacement and an erasure. Each pin selects its own full body. The history fixture restores both live and retired versions. Independent SQL comparisons catch attempts that fail after a partial effect. The shared write proves two assignments and their feed frame. Closed-operation probes reject unsupported implementations and attempted effect claims. A local issue deduplication key and a repeat import use different replay paths. The metadata checks read all installed descriptors and compare the reflected and direct operation bodies. A package member's appearance in reflection alone cannot demonstrate its behavior.

## Required keys still open

Of the original 68 unresolved required keys, 13 remain in Core. The ten required Section 4 keys now have an individual ruling with direct scenarios and effect comparisons. Ten other Section 4 keys remain open as conditional. Parent judgments never automatically settle their child clauses. Review [the register](retry-a/review.tsv), [the named decisions](../../findings.mjs), [the controls](../../qualify.mjs) and [the unmodified kit states](retry-a/states.tsv).

| Remaining required Core key | Status and next verification |
|---|---|
| `show-hidden-reads-as-missing` | Observer GET, revisions, PATCH and DELETE matched the missing case for a seeded hidden resource. Creating PUT and proposed-id collision behavior, point pins and all stream variants still need the same visibility comparison |
| `authority-reserved-core-types` | An installed type authority and the foreign versus reserved relationship check cover only a subset. Review all literal names and refinements against the embedded authority |
| `identity-basis-open-union` | Installed actors exercise the known basis arms. Check an unknown arm against the reader and pin's generated open-union rule independently |
| `duration-iso8601` | The timestamp checks exercise real instants. Supply an applicable duration producer and test the exact uppercase grammar or establish a documented producer-side condition |
| `rel-relationship-is-resource` | Point-read, independent revision, ordinary update and endpoint guards passed. Relationship-as-endpoint and relationship-as-target still need specific assertions |
| `bead-schema-wire-form` | Installed scalar, array, ref and embedded JSON forms checked. Close the remaining union and refinement cases or document their conditions per source clause |
| `type-ref-served-absolute` | Registry identities are pinned. Review all served and reflected TypeRef-bearing descriptor positions, including nested references |
| `package-member-abstract` | Registry members have concrete operation representations and names. Independently verify abstract package and relationship type-descriptor refinements |
| `relationship-type-inherited-modifiers` | Concrete dependency and foreign edge behavior are exercised. Check a descriptor inheritance chain, inherited safety flags and service-maintained ancestry |
| `read-request-floor-controls-honored` | Bounded reads independently check limit, malformed continuations and resumption. Complete ordering and bound proofs across every offered control, including combinations |
| `outcome-open-non-domain-arms` | Success, declared failure and fault observed. Supply an unknown-arm reader test and verify the generated acceptance branch, without counting schema-only evidence as wire behavior |
| `call-credential-terminates` | The installed registry rejects unbound implementations and the forged channel assertion fails. Complete the credential-propagation proof at the actual handler and any egress boundary |
| `import-refuses-projected` | The installed history preflight test sends a projected header and expects 400. The independent transfer check also rejects malformed framing without feed effects. Individually bind the exact Problem for projected input, empty prefix and the accepted filtered-whole counterpart to the same active profile |

The [paired summaries](retry-a/summary.json) name each mandatory key. The [review table](retry-b/review.tsv) reports exactly **122** open rows with links to earlier suites and 2,712 open rows without those leads. In particular, the history preflight test in `tests/history/mod.rs` names a projected refusal and a filtered admission. That test checks 400 for the former. The missing review is its exact problem, its own unchanged first prefix and a paired installed HTTP transcript for the latter. The protected-role SQL and HTTP scenarios distinguish authorization denial, absent state and retired resources. These checks still leave the visibility comparison across every resolving primitive unsettled.

The remainder includes compound normative fragments, transport and generated declarations, conditional packages and reviewed-but-unbound historical test leads. Each open row still blocks. Exclusions only apply to the named fixtures. An excluded member gives no credit to its package. The verdict also rejects test, input, advertisement, storage and capability-tree drift. Discovery-only, reference, harness, static or metadata success alone authorizes no compatibility claim. No tracker or external claim follows from the raw passes. Further review should attach an executable positive and negative comparison to each active clause, explain conditionally absent contracts by key, and repeat the two isolated runs before revising the decision.
