# Casefile work consumer 1.0.0 — live work and recovery

[Casefile v1](../../docs/specs/casefile-v1.md) defines the consumer obligations. The [change review](../CASEFILE-REVIEW.md#p10) separates installed observations from draft admission. For the migration and corresponding native calls see [route selection](../../docs/native-casefile.md#route-selection).

This test package builds a Rust subprocess against the public `bpim` crate. A separate Node program checks the live protocol. Neither program opens the database. The provider owns the cut, definitions, actual assignments, attempts, work and accepted results. The driver uses restricted local routing and acquisition pins to reconstruct a command. Use an empty, operator-controlled directory for locators and keep it private. Treat full protocol replies as sensitive. The checker reports the scenario and discovered catalog revision. Keep failure output in private scratch.

## Provenance and inputs

The consumer story follows [PIM issue 126](https://github.com/dixson3/pim/issues/126) and the portable work scenario of [Momotron issue 49](https://github.com/dixson3/momotron/issues/49). The original and adapted process files listed in `inputs/SHA256SUMS` are byte copies of the public `tests/fixtures/definitions` inputs in bpim at `c7cb8788402dd5207d3cb99a307203385ab43d16`. The original process comes from `dixson3/momotron` revision `fa35c61904a61dc43ceae53c408fd85e40f4d3c1`. The adapted process is the previous strict-format control. The two plans and review mount are the three files from the sibling `casefile/` fixture directory. Both projects are MIT licensed, copyright 2026 James Dixson. See the repository [license](../../LICENSE). The synthetic owner pair, role observations and response assertions are from this test package. The role strings are labels and never cause a file or subprocess to run. `inputs/SHA256SUMS` pins the five definitions, three synthetic role documents and sample artifact. The adapted control is included for comparison. The live command uses the original leaf, both plan editions and the shared review.

The two plans and the review use the public fixture bytes at `b1818d6fac2069847dedc9c2b51afd95226eee71`. Compare each to `tests/fixtures/definitions/casefile/` here. The synthetic Markdown and note are MIT licensed under the repository license, copyright 2026 James Dixson. The work checker hashes the note and includes its digest in the submitted report. It checks the base input inventory against the versioned manifest before launching any driver.

## Installed rehearsal

From the checkout root on Linux use Node 24, Rust 2024 tooling, curl, rootless Podman, the PostgreSQL 16 Alpine image and a populated locked Cargo cache. Reserve the loopback port in `STORY_PORT` (default 18726). The helper starts a private PostgreSQL socket and installed service with the restricted application role. It creates five synthetic principals and two human identities, records method and route receipts and removes its case locators, service and database on exit. The prefix and build tree belong to the following shell.

```bash
set -euo pipefail
mkdir -p target
scratch=$(mktemp -d "$PWD/target/work-v1.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
export CARGO_TARGET_DIR="$scratch/build"
root="$PWD/conformance/consumer-v1"
bin="$scratch/install/bin"
cargo install --locked --offline --debug --path . --root "$scratch/install"
cargo install --locked --offline --debug --path "$root" --root "$scratch/install"
bash "$root/run-live" "$bin" "$bin/bpim-contract-driver" "$root/inputs" "$scratch"
```

## Shared subprocess runner

For an already installed, dedicated service start `bpimd` with `BPIM_HTTP_RECEIPTS=1` and direct stderr to an empty private file. Set `STORY_RECEIPTS` to this file for the zero-write check. Run `node conformance/consumer-v1/check.mjs DRIVER INPUTS SCRATCH` with the following variables. Each story creates a distinct case and binds to one origin. The caller supplies a private scratch parent. Each session receives the input root through `STORY_INPUTS`.

| Variable | Purpose |
| --- | --- |
| `BPIM_BASE_URL` | Live provider origin |
| `BPIM_TOKEN` | Synthetic owner credential |
| `STORY_WORKER` | Worker credential |
| `STORY_SUBMITTER` | Outsider credential for the named submitter |
| `STORY_REVIEWER` | Reviewer credential |
| `STORY_ACTOR` | `worker` |

Import `session` from `session.mjs` for a fresh driver per story. Use `const peer = session(driver, inputs, overrides)` and `await peer.request(op, args)` for successful operations. Pass `true` as the third argument for an expected refusal and check the returned code. `await peer.stop()` checks close and output EOF. `await peer.stop(false)` exercises input EOF. On assertion failure call `peer.kill()` in a finally block. Supply the mode and locator explicitly on open. Every live process starts with `probe`, including after a restart.

The stream consumes one version-one JSON request per line. The request has an increasing integer `id`, an `op` and an object `args`. Match `id` on both branches of the reply. The `ok` flag selects `result` or `error`. Bound calls by a caller deadline as well as the driver's 15-second dispatch timeout. End a session with `close` or input EOF. Configure `STORY_REQUIRE_REVISION` to constrain the live catalog digest. New work requires a successful live discovery check. The driver does not switch to a different backend on a service error.

## Live evidence

The checker compares the returned mount pins with the registry, hashes with input bytes, task schema with the independent expectations and stored caller with invocation parameters. It checks a wrong plan pin, malformed submissions and a wrong summary type before a valid submission. With provider receipts enabled, rejected revision probes permit only discovery GETs. The fresh locator stays absent. A dead loopback origin also refuses a live reopen.

The session drops a complete submit reply at the JSON Lines boundary before decoding it and ends the original driver. A new process reopens from private case coordinates. It reads the public outcome and submission before replay, compares the stored report with the submitted packet, hashes the stored submission and checks the projected summary, producer, attempt, plan and submission links. The private acquisition files contain the original command pins and actor for each attempt. The checker verifies the recovered transaction and call by identical replay, refuses an altered packet and compares the full cursor and outcome. A second case uses an ordinary failure, a distinct retry and the same recovery checks. A third case enables and seals the owner guard and observes the request and reviewer decision.

The deadline control suspends a real subprocess and verifies caller termination. The live check also exercises duplicate IDs, explicit close and input EOF. The protocol loss occurs between the subprocess and caller after the provider has replied. The evidence covers the synthetic public work story. Declaration contrasts, disconnected verification and the separate draft inventory have their own acceptance tasks.

## Declaration checks in the installed rehearsal

The same `run-live` command runs the declaration checks before the work and recovery cases. Capture stdout in private scratch. The version-one JSON lines identify the variant, probe, claimed stage, source ID, byte hash, provider digest, verdict and exact diagnostic. Projection observations include `retained`. The separate missing-evidence observation records the provider refusal. Require a successful command exit and all nine observations. A truncated run cannot establish the matrix.

`declarations.json` pins four independent byte sequences and their expected observations. The three additional MIT test inputs reproduce `work_source` in `tests/support/casefile_mounts.rs` by deleting exactly the indicated declaration bytes once from the original, preserving whitespace and the final newline. The control files keep the original fixture attribution. All other mounts use the same checked public plan and review files. The provider assigns a fresh revision to each installation. Each session reads back all four sources, checks the exact bytes and origin, and describes the returned leaf pin through the public Client. The driver compares the description with the stored graph and digest at that revision.

| Input | accepts-schema | summary-projection |
| --- | --- | --- |
| Original | pass | pass |
| Remove `:accepts` | fail | pass |
| Remove `:outputs` map on the end element | pass | fail |
| Remove both | fail | fail |

Each cell starts a new process and creates its own case. Admission checks reject a different content hash and an incomplete advertised profile before publishing. A nonexistent revision must fail description before use. Each refusal preserves the public cursor. Both probes require a matching caller and successful worker claim. The schema probe checks the task declaration alone. The projection probe submits a valid result and independently verifies the retained report, typed outputs, producer, plan, attempt and record links before checking the end field. Only an absent declaration at the named element or a missing projected field with the corresponding empty declaration and empty public projection earns the expected failure. Malformed surviving facts abort the command. A ninth case omits typed evidence from the public submission, expects `stale-dispatch`, and checks the unchanged cursor and empty attempt history.

`observeDeclaration({driver,inputs,scratch}, edition, probe)` in `controls.mjs` takes a pinned `{file,sha256}` and one probe name. The caller supplies a fresh private scratch directory and the exact input root. `work.mjs` shares the four mounts, invocation, caller read and acquisition path with the ordinary story. `session.mjs` owns process framing and timeout handling. The checker consults the expected matrix only after it has the observations. Keep protocol frames and raw sources in private scratch. The printed rows contain only source identifiers, digests and validation facts.

## Disconnected rehearsal, version 1

Use the installed paths and private scratch parent from the installed rehearsal above. Select the evidence suite explicitly.

```bash
STORY_SUITE=offline bash "$root/run-live" "$bin" "$bin/bpim-contract-driver" "$root/inputs" "$scratch"
```

The live phase completes public work and two synthetic delivery cases. `src/delivery.rs` adapts the public commands from `tests/decisions.rs` and the ownership, delivery, settlement and continuation helpers in `tests/support/`. Installation embeds the MIT inputs `tests/fixtures/definitions/delivery/{parent,child}.edn` from this same checkout. The actions refer to a synthetic commit and workspace. Only the four configured actors make workflow calls. The reviewer rejects the candidate plan on both routes. On the held route the worker records the interruption and the reviewer authorizes continuation. The replacement supplies the additional observations. Both parents settle once and record integration, retention and cleanup.

A live `export` takes absolute, distinct `path` and `anchor` arguments. Use new destinations under private directories. The driver saves the exact public signed bytes at `path` and a separate mode-0600 anchor at `anchor`. Keep the returned `anchor_sha256` in a trusted channel independent of the cut. `capture.mjs` moves the signed bytes to a new directory. A separate live process reopens with the public Client and checks the provider discovery, definition profile, case identity, current cursor, complete evidence and outcome or recovery view. These private comparisons stay with the checker. The wrapper stops the service, waits for its process, removes the database and checks the loopback endpoint before running the disconnected phase. It cleans up its private comparison files on exit.

### Admission and reads

Launch the installed executable with `--offline ABSOLUTE_RELOCATED_CUT` before any input. Pass only `STORY_ANCHOR` (an absolute private file path) and `STORY_ANCHOR_SHA256` (the trusted hex digest of that file). Use `session(driver, inputs, {STORY_ANCHOR, STORY_ANCHOR_SHA256}, 30000, cutPath)` to get that isolated environment. The executable constructs the offline reader directly and has no origin, live credentials, database, source tree, claim files or prior session in this mode. The authenticated `recorded` field describes the captured service. The reader advertises `read_only` separately.

1. Send `probe` with `{}`. The driver checks the external pin, completeness of historical references, the public `case_evidence::Reader::verify` result and the published portable profile before admitting a session. The history check requires each referenced revision to exist before the reader indexes it. Snapshot, address, case, generation, cursor, artifact membership and Ed25519 signature must all verify.
2. Send `open` with `mode` equal to `offline`, `locator` equal to the exact absolute argument, `store` equal to the independently expected case ID and `read_only` equal to `true`. The driver repeats verification on open and each read. `inspect` returns the generation, cursor and heads. `evidence` returns the authenticated public document and byte inventory. `resource` takes a revision `pin`, `artifact` takes a relative `path` and `owner` takes an `owner` identifier for the reader's public status view. End with `close` or EOF.
3. In live mode `probe` always discovers the configured service. Both live and offline `inspect` use the signed public cut. `export` requires independent destinations. Recovery credentials and private restoration data have no role in these reads.

`offline.mjs` compares all events, revisions, heads, schema fingerprints, profile features and inventory against the second authenticated live read. It rehashes artifact bytes and checks public record links for the caller, dispatch, output, approved edition, deciding attempt, original child, human decision, replacement and chained receipts. The recorded live state remains available to the checker alone. Negative cases use disposable copies. A fresh synthetic Ed25519 authority first signs an unchanged compatible control and then signs individual incomplete or incompatible documents with matching external hashes. The public checks also exercise missing anchors, a changed file after discovery, swapped stores, invalid signatures, missing mandatory resources, dead live discovery, refused writable opens and mutations. All three original archive digests must survive the exercise. The checker removes the test keys and synthetic artifacts with the private scratch directory. This command exercises only the public evidence format. Private resumption, import and generation histories have separate delivery checks.

## Opt-in local comparison

Run from the delivery root with the same installed binaries and scratch parent described above. Supply the authorized absolute physical directory through an operator variable. Use the original directory in its designated sibling worktree and a private scratch parent in this workspace. The caller needs the managed interpreter already available to uv. The public command and installation work without this input.

```bash
"$bin/bpim-contract-driver" --verify-inputs "$CONTRACT_INPUTS"
STORY_SUITE=local bash "$root/run-live" "$bin" "$bin/bpim-contract-driver" "$CONTRACT_INPUTS" "$scratch"
"$bin/bpim-contract-driver" --verify-inputs "$CONTRACT_INPUTS"
```

The opt-in Rust verifier checks the physical root, the manifest and both independent SHA-256 inventories. It sorts regular UTF-8 relative names by bytes and hashes each line as lowercase digest, two spaces, relative name and LF. Directory caches are excluded. It refuses nonregular entries, symlinks, drift, missing files and extra files. The manifest must bind all 13 input bytes and the complete listing has 25 members. The four public commitments in local-pins.json allow the operator to recompute and compare the three inventories and the authorized relative location without publishing the listing. The checker repeats verification around each execution. Keep any separate external reports in private disposable storage. The harness uses uv run --no-project python -B with isolated working, home, temporary and cache directories. It invokes the installed JSON Lines executable directly and drops private reports after reading only the verdicts.

### Current installed evidence

The unmodified external baseline and all four individually selected invocations each stopped at admission after pin verification. Each external exit was 1. An external baseline failure remains visible even when the native command exits successfully. The unexecuted external cases include all work checks, semantic contrasts and story branches beyond admission. The separately exercised native cases use the same installed Rust executable, authenticated public Client operations, and isolated PostgreSQL state. The same controls and work modules run in both modes. The local invocation supplies each verified file from the designated directory directly. Both proof paths read all four exact sources, their own service pins and stored origin digests. Every process and plan still undergoes public validation. The shared selector binding comes from the approved plan. There is no synthetic replacement path. The checker keeps names, artifacts, emitted commands and raw replies in the private run.

The initial validation failure was at publication of the shared document. Two independent grammar issues affected it. A role reference on a human is optional on the approval route. The second supported declaration of a bounded review puts the zero additional cycle count inside a policy map. See [the plan and observer checks](../../docs/native-generations.md#binding-an-approval-to-the-policy-reviewer) for the authority boundary. The named review mandate is explicit in the installed plan. Source task properties remain as declared.

The installed live run advanced through claim in eight distinct cases. In schema and projection order, the four verdict pairs were pass/pass, fail/pass, pass/fail and fail/fail. Each valid submission was publicly retained even under the combined removal. The only failure diagnoses were the absent acceptance declaration on the work node and the absent declared projection at the end node. The checker compares each observed verdict with the local expectation and the independent declaration controls. Both versions of the plan came from pinned inputs. Stored public evidence supplies the edition, selectors, shared approval and review pin, input bytes, real edge and dispatched step. The draft actor inventory is checked separately. The disposable provider uses its own test principals. The worker claims, a distinct submitter completes and the plan names a separate human. The work probe verifies the pinned agent sources, both shared processes and their selectors from public records. Consumer-side packet screening and provider-side typed submission refusals retain separate effects. The lost reply is intercepted after the commit and before the caller decodes the reply. A second process reads the submission by public history, checks the canonical digest, retries and compares both the conflicting receipt and the cursor after refusal. A bounded failure run consumes both attempts. A separate run succeeds on its second assignment.

The result summary separates native compatibility, original harness admission and unsupported optional features. The installed comparison emits per-probe statuses and aggregate counts without any source text, store locator, transcript or private digest. Verify the exit code and all observations. A refused mount, a missing lease, any other unexpected error or an incomplete matrix fails the native run. A declaration probe may fail only with its own precise diagnostic. Cases involving successive generations and the optional receipt protocol belong to separate qualifications. The installed public parent study remains an independent test.

For independent comparison, execute the ordinary public rehearsal without STORY_SUITE using the public inputs from the installation example. Compare only the declaration verdicts, retained producer and submission links, acknowledgment digest relations and retry effects. Expect edition pins to differ when sources differ. Both editions of each plan and all mounted process sources are compared byte-for-byte with their own service readbacks. Never merge the local and public inventories.

Use the installed verifier before and after each external invocation and each direct session. Keep the directory outside the package. Run the standalone wrapper from the repository root. An absolute physical path is required. The command loads no fallback definitions on a refusal. Mark any mismatch in the eight expected observations, any missing claim or retention check, any source drift, and any unexpected refusal as a failed native check. The external contract has no negotiated draft package version. The comparison examines eight versioned capability requests, the original compatible version set, the six requested binding names and each required storage flag. The installed Rust service speaks the native HTTP profile and uses PostgreSQL. It advertises a versioned catalog of operations and mounted profiles rather than the requested dated capability vector, local EDN writer, local EDN execution and local EDN graph export. The capability map in native-admission.mjs checks operation names and revisions, including mount, invoke, projection, lease, decision, cycle, export and evidence. Its negative admission checks apply the supplied deltas independently and recheck live discovery in a fresh process per refusal. They count only GETs and verify destination existence and checkpoint identity. The installed Rust runner also pins a required incompatible catalog digest and checks the rejected open on both destination types. Lost submission recovery uses the public occurrence, submission and acknowledgment. It does not establish an optional durable command receipt interface.

## Guard cycles

Run the installed binaries with a writable scratch directory under the checkout and the installed public fixture directory.

```bash
STORY_SUITE=cycles bash conformance/consumer-v1/run-live "$bin" "$driver" "$inputs" "$scratch"
```

For a paired run, export CYCLE_INPUTS pointing at the authorized, pinned read-only directory. The launcher uses the installed verifier around the local work controls and the cycle reader checks the pins around each story. Both cycle profiles use the same test service and configured principals. Separate disposable databases supply the ordinary work controls. Keep scratch, service logs, and archives local.

Each branch closes A, reopens on B, refuses a stale response, and checks the remaining blockers after the first hook. Two branches finish in opposite orders. The third exhausts mandatory review and checks the blocked dependent. The reader compares live and restarted evidence, follows the revision history back to the older closure, and verifies the pins behind each output. The launcher stops the service and database before starting the authenticated offline readers.

The checker requires a passing baseline and the intended diagnostic on each perturbed copy. It also opens a changed archive with the original trust anchor and checks the actual refusal. The paired run resolves the pinned expectations in memory. Only aggregate counts are reported for each profile. An unexpected error, missing control, ambiguous match, or incomplete inventory fails the command.

## Public recovery supplements

Run these synthetic stories with the installed casefile service and Rust contract driver, the public fixture directory and an empty scratch parent. The launcher starts a disposable database and stops both services before the disconnected checks.

```bash
STORY_SUITE=recovery bash conformance/consumer-v1/run-live "$bin" "$driver" "$inputs" "$scratch"
```

### Interrupted delivery (#84, review 8139690415)

The Rust consumer records a launch before dispatch and uses a private journal beside the test locator. Each synthetic worker has a session and turn. The fixture provides explicit worker and writer closure observations, with a separate writer in the delegated case. The consumer checks the envelope, original deadline, release and final formatted artifact before first submission. The scratch files represent synthetic inputs from a trusted test producer. The fixture uses no model or session controller.

On incomplete evidence the journal retains the attempt, missing fact and operator action. A new reader checks both the summary and full record on two resumes. It checks that the authenticated provider cursor, child submissions, parent settlement and integration readiness show no progress. Refusal is a consumer decision. Authorization, command preconditions, stored results and original acknowledgment replay come from the authenticated public Casefile API.

The lost-response branch discards the first response and reopens by locator. It reads the prior child submission before replay, changes local formatted bytes and uses the recorded intent. The same key with a different payload and a replay by an unauthorized caller must both fail. After relocation, the offline process checks the archived producer, dispatch, attempt, typed output, actor, acknowledgment pins and closure against independent live observations. Diagnostic controls perturb a passing sample one relation at a time.

### Serial parent experiment

The companion experiment uses four fresh reader processes for guarded parent settlement, integration, retention and cleanup. It checks readiness and retained submissions at each cut, then resolves the exact settlement evidence and successor in the relocated archive. Both supplements use synthetic public data and have separate coverage from the draft and provider tests. The launcher deletes its transient journal and comparison files on exit.
