# Wire qualification and review

For the Casefile change, consult the [issue 7 review](CASEFILE-REVIEW.md), its [permission gap](CASEFILE-REVIEW.md#p5) and [decision record](../docs/adr/0001-casefile-bdp.md). This is the starting point for tracing requirements and replay checks. It leaves candidate identification, final verdict and release evidence to the release report.

The [paired installation assessment](results/issue-6/INSTALLED.md) applies to the tested Issue 6 source and declared scopes. Follow [the qualification procedure](QUALIFICATION.md) and run `scripts/check --qualification` twice from clean inputs. **Both [supplementary clients](results/issue-6/INSTALLED.md#required-supplementary-installation-checks) must also pass before and after restart** on a fresh writable scope provisioned with selectors enabled. Repeat those checks for any merge candidate. The earlier [withheld review](results/issue-6/RELEASE.md) retains its original verdict.

## Reproduce

Start at a clean checkout of the `source` recorded in the run's `identity.json`. Use a short local checkout path on Linux x86-64. PostgreSQL's Unix socket name has a length limit. Install the tools listed in [the harness guide](README.md), Rustfmt and Clippy, and make the locked crates and rootless Podman image `postgres:16-alpine` available. The controller of the checkout needs permission to run rootless containers and bind ephemeral loopback ports. The first run fetches the pin and the checksummed Node archive. A local Git repository containing the pin may be used. The archive and executable digests are still checked.

```sh
scripts/check --qualification
```

Each invocation creates its own build, package, install prefix, consumer, test label, PostgreSQL clusters, roles, ephemeral listener, staging tree and scopes. Run sequentially from the same source to repeat. Stage verifies the complete archived input list before every adaptation. Cargo may reuse its dependency cache. The harness reuses only the content-verified archives under `.h` and takes an exclusive lock during the installed phase. Set `BDP_SOURCE` to a reviewed local checkout if necessary. A local working-tree edit to that checkout cannot change `git archive` of the pinned object.

Preserve the exit code. A successful release requires zero from the entire command, including the final container and directory checks. A completed assessment prints a unique `.h/q-*.evidence` path. A failure before assessment can produce only a diagnostic. Never use another directory as a fallback. A subsequent run can replace `.h/results.json` and other intermediate files. Keep those private. The reporting code accepts only the current installation and clean source, checks the full test list and inventory, and rejects focused evidence. A red review is a successful reproduction of a withholding decision only when every preceding stage completed, all expected controls rejected, and the remaining gap list agrees.

To list the review queue from the repository root, set `run` to the evidence directory printed by that invocation. State is column five. The original matrix gives the complete requirement text at the same key.

```sh
awk -F '\t' '$5 == "open" && $4 == "required" {print $1, $2}' "$run/review.tsv"
awk -F '\t' '$5 == "shared" {print $1, $6}' "$run/review.tsv"
```

## Profiles and observations

Use the returned scope URL including its trailing slash. Anonymous `GET` of that URL gives the service descriptor with its resolved base and metadata link. `GET sys/capabilities` returns the live representation. Inspect `body.core` and `body.scope` before choosing a request. Authorization still applies to each operation. Ordinary scopes provide versioned resources with permanent identifiers. The reader has no write primitives. The writer enables point projection, conditional writes, history restore and a bounded import window. Enumeration, revision and export projection stay disabled. The gate's ordinary fixture has a two-entry retention and snapshot bound and current-only imports. A restricted fixture also disables proposed identities and revision guards. Each import registration gets an independent scope to keep its seeds and totals local. The direct gate retains its sequence for upstream cases sharing earlier writes. Protected Casefiles have their own read floor and native workflows. A separate ordinary scope admits a second, read-only principal for the refusal and unchanged-state checks.

Run the daemon and authenticate as described in the [project guide](../README.md). Provision a fresh scope with `bpim create-scope --request-id independent-audit` and export the returned `address` as `SCOPE`. Export the owner credential as `BPIM_TOKEN`. Use a trusted local endpoint. The initial staging step supplies `.h/node`. The following independent Node client uses only standard fetch, checks discovery against the advertised service metadata and reads the installed operation catalog.

```sh
.h/node --input-type=module <<'JS'
import assert from 'node:assert/strict';
const url = new URL(process.env.SCOPE);
assert(url.pathname.endsWith('/') && process.env.BPIM_TOKEN);
const descriptor = await fetch(url, {redirect: 'error'});
assert.equal(descriptor.status, 200);
const home = await descriptor.json();
assert.equal(home.scope, url.href);
assert.equal(home.links.serviceMeta, new URL('sys/capabilities', url).href);
const response = await fetch(home.links.serviceMeta, {redirect: 'error'});
assert.equal(response.status, 200);
const caps = await response.json();
assert(caps.body.core.call);
const result = await fetch(new URL('sys/packages/stdlib/reflect/-/call', url), {
  method: 'POST', redirect: 'error',
  headers: {authorization: `Bearer ${process.env.BPIM_TOKEN}`, 'content-type': 'application/json', accept: 'application/json'},
  body: JSON.stringify({arguments: {}, idempotencyKey: 'independent-catalog'})
});
assert.equal(result.status, 200);
const {outcome} = await result.json();
assert.equal(outcome.kind, 'success');
console.log(outcome.value.map(member => member.memberName));
JS
```

The write kit uses [the Issue fixture](subject.json). Installed read members are `stdlib/reflect`, `stdlib/query` and `issue/ready`. Writable registries also include `issue/claim`, `issue/unclaim`, `issue/close`, `issue/reopen` and `native/assign`. `reflect` is intrinsic. The native assignment is a provider extension. Reflecting or reading a descriptor proves its presence only. See the [call guide](../docs/native-calls.md) for the installed argument and result contracts. Server-side traversal, omitted catalog members, aliases, live SSE, revival, compact filtering, projected export and unrestricted history restoration are outside the offered or tested profiles. Read the actual profile trees in `results.json`. The protected floor permits discovery and controlled reads. Native transitions remain authoritative under direct writes, bulk loads, dispatch and replay attempts.

## Reading a run

The [release review](results/issue-6/RELEASE.md) links both clean installations and the [row dispositions](results/issue-6/dispositions.tsv). Run `node conformance/results/issue-6/dispositions.mjs` from the report checkout to verify both payload sets and rebuild the index in memory. The script reads the matrix, previous decisions and the two release reports. It requires exact key order and identical row decisions. Use the source commit in each identity to rerun the installed campaign.

The public client joins generated operations to the actual method, status and media, then checks received values before discarding their contents. The structure register in `results.json` records representative exchange numbers. Two stdlib query codes have explicit discrepancy records with real statuses. A release requires both an empty unresolved set and an empty discrepancy set. Exact frozen comparisons and the deletion controls guard against losing an exchange, semantic assertion or discrepancy. The signatures expose optional query projection. Test projection on the writer with a valid selector, contrast a malformed selector and compare the returned ids with the unmasked result.

Join `review.tsv` to [matrix.tsv](matrix.tsv) on its exact first field and compare with `states.tsv`. The first retains an independent review status. The second retains the inventory engine's interpretation. `results.json` records discovery, scope and control outcomes, each gate verdict, raw operation claims and observed pairs, kit applicability and reasons, and independent scenarios. `receipts.json` preserves method, operation and status in assertion order. Independent observations use one-based indices into each named scenario's captures, with query names, status, media and problem or outcome when checked. Read the comparisons in [probes.mjs](probes.mjs) at the tested commit for the exact fixtures and effect assertions. No request bodies, resource contents, credentials or daemon addresses are required to compare these results. `tests.txt` lists the installed-run test labels. Its resource and restore suites exercise head and ledger comparisons, reply loss, concurrency, crash and protected workflows. Those names are supporting leads for the finer requirements. `process.json` records the process and database checks. `identity.json` binds the source commit, tree, binaries, locks, toolchain, upstream and adapter inputs. Differing binary hashes require review even when the semantic receipts agree.

- **Covered** is limited to the cited case or exact key. A declared 409 call failure uses the declared outcome. A protocol refusal uses a separate problem response. Independent assertions check exact status, type, code and effect boundaries. Each operation and fault must have both a witnessed upstream case and an independent client exchange.
- **Supplement** preserves the upstream registration or non-applicability and links an independent scenario. The bounded import fixture commits the first 128 records including the begin record, defers the next, observes the missing future head, resumes at 129, verifies 131 effects and replays without new effects. Assignment preflights a missing neighbor, compares the unchanged head and feed, then verifies two persisted heads, one transaction and retry stability. The kit's chosen claim fixture has one target. These supplements do not turn the upstream exclusions into passes. The complete SQL comparison and readback procedure is in the [reassessment](results/issue-6/REASSESSMENT.md).
- **Shared** is the historical label for a kit check that reused inputs or saw only discovery. All eleven candidates now have separate supplement rows on their own profile, with explicit client receipt ranges. No fresh span is attributed to an earlier callback.
- **Excluded** records the stated profile condition or a member absent from all four registry reads. **Static** and **harness** have zero wire credit. The suite registration points to its individual adapted gate cases. **Open** includes unresolved conditions and unverified guarantees. Prior resource, history and call links are leads for review. No passing test name, generated type, reference result or successful aggregate exit closes a row automatically.

The five capability-only observations have individual entries. In particular the typed adapter may reject the filtered list without sending it. The public client separately checks a structured `has(body.text)` filter on the ordinary scope, a malformed filter, and preservation of the feed. This does not establish support for the compact spelling. The other four entries check forwarding and refusals, surface shape, the intrinsic representation and all required fields against observed profiles. The static problem vocabulary earns no transport credit.

## Rechecks and limits

The callback kills and reaps the installed daemon during the pinned restart obligation, checks socket refusal, starts the same executable under a new PID on the same origin, and requires the same HTTP revision and content and a new PostgreSQL read of the committed head and unique commit before acknowledging the kit. The control with no database must fail startup. The inaccessible and wrong-subject controls exercise real clients. Inventory mutations and evidence mutations run against copies. See `controls.mjs` and `qualify.mjs` for the explicit rejection criteria. Receipt hashes detect drift in reviewed inputs. A change to the expected contract requires rechecking the observed assertions against the pin, including extra or missing requests and the relevant profile.

The upstream gate adaptation changes registration, transport and fixture allocation. The kit observer records progress through the original public main function. The application supplies a local restart callback through the supported provider interface. Upstream source, signatures, locked dependency graph and kit assertions stay pinned. The native operation registry, independent client, named SQL proofs and stricter publication gate are local. Review the [pin update procedure](README.md) before changing any of them. Recheck provenance and license, advance the archived input manifest, embedded pin and generated bindings together, regenerate the unadapted suite and case list, replay the adapter, review added, removed and changed matrix keys and receipts, and run the release command twice. Keep the original failing baseline with its source identity.

Issue 6 evidence concerns BDP ordinary scopes. Casefile extension qualification and Beads command-line or server compatibility require their own contracts. For bpim#5 and dixson3/pim#125, consumers can exercise the exact pinned subset on separately provisioned scopes. Generic compatibility remains unproven. Issue 9 can use the tested source and evidence identities to repeat the checks independently. Any new upstream revision or change in offered packages requires its own review.
