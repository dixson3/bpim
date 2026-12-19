# Workflow definition provider contract (issue 3, milestone 1)

The provider implements `bpim.workflow-definitions/1` on an active Casefile. The Core wire baseline is [BDP 8d9cab6765af898f67e88cd91fd2e09aa3767eaa](https://github.com/dixson3/bdp/tree/8d9cab6765af898f67e88cd91fd2e09aa3767eaa/specs/generated), with local OpenAPI SHA-256 `4336fdd7ffb06c15fe852ca45dff5647f5b8c6ddbfcbe254d7d32277ae913db2`. This contract is intended for [PIM #115](https://github.com/dixson3/pim/issues/115) and its [#110](https://github.com/dixson3/pim/issues/110) dependency. PIM owns its document load and subsequent execution. BPIM validates and publishes definition revisions now. Invocation and readiness are subsequent work.

## Discovery and wire operations

Open the Casefile on the configured service using `GET /bpim/v1/casefiles/{id}`. Its descriptor supplies `id`, `address`, `generation`, `state`. The authenticated principal must be its owner, granted worker, or designated human approver. Out-of-scope and missing resources use the same 404 Problem.

| Method and path | Authority | Result |
| --- | --- | --- |
| `GET /bpim/v1/casefiles/{id}/definitions/profile` | Scope reader | `profile`, `formats`, `scope` (the opened case address), `operations` |
| `POST /bpim/v1/casefiles/{id}/definitions/validate` | Owner | Checked definition body, no durable changes |
| `POST /bpim/v1/casefiles/{id}/workflow/publish-definition` | Owner, `Idempotency-Key` required | Local `{id,rev}` |
| `GET {case.address}definition/{name}?revision={rev}` | Scope reader | Core envelope `{id:{id,rev},type,body}`, ETag, BDP-Cause and BDP-Revision |

The discovery response advertises `profile: "bpim.workflow-definitions/1"`, `formats: ["beads-toml", "beads-edn", "pim-process-edn"]` and `operations: ["validate", "publish-definition", "pinned-show"]`. Consumers check these and the scope before POST. Unknown profile, absent capability and unsupported format must be reported to the caller. Both POSTs accept the same closed request object. For example:

```json
{
  "generation": 1,
  "name": "checks",
  "source_id": "example/repository/checks.edn",
  "format": "beads-edn",
  "source": "{:formula \"checks\" :version 1 :type \"workflow\" :vars {\"repo\" {:required true}} :steps [{:id \"lint\" :title \"Lint {{repo}}\"}]}"
}
```

Use the observed generation on both requests. Validation failures yield HTTP 400 `application/problem+json` with code `invalid-definition`, `field`, and `cause`. A stale generation or changed arguments under an existing request key yields 409. An accessible non-owner receives 403. The general [issue 2 receipt contract](issue-2-provider.md) applies. Publication validates anew for a fresh keyed operation, uses the case row lock, and commits the revision, current pointer and receipt in one transaction. Retained revisions are searched for the same profile, format, origin label and original source bytes before appending. The old pin is returned when an edition is found, including after restart or publication of another edition. A replay never rewinds current. Different source origins, formats or bytes under a fresh key create separate revisions. Schema version 1, source SHA-256 and the BDP opaque revision are independent identities.

The resource type is `bpim/workflow-definition`. Its body consists of `profile`, `format`, `source_id`, `source`, `digest` (SHA-256 hex over the original UTF-8 source) and `graph`. No user-supplied graph, scope, role or execution state is accepted. The logical ID is `definition/{name}` in the opened scope. The graph includes `steps` (`id`, `title`, `description`, `needs`, `locator`), `parameters` (string declaration, required or default, locator, uses), `description`, `edges` (`from`, `to`, `locator`) and `provenance`. Native provenance includes the document ID, namespace, process alias, title, start/end, nodes with agent executor data and named flows. Formula provenance contains the source formula name. The `needs` array lists prerequisites of the step. All prerequisites must be met for a join. Source and normalized graph are retained with every revision. A Core show without revision retrieves current for inspection. Consumers use a scope-local or explicitly local qualified pin with a nonempty revision for execution input.

## Input profile

Source is UTF-8 text up to 256 KiB and 32 collection nesting levels. Alias names for definition, formula, parameter, step, process and element use `[A-Za-z][A-Za-z0-9_-]{0,63}`. Native namespace also permits dot-separated alias components and disallows `.lock` suffixes. Text must be valid Unicode without NUL. `source_id` is an opaque nonempty string up to 512 characters. Original whitespace, escaping, comments, and CRLF are preserved through publication. Use byte reads followed by UTF-8 decoding when loading files.

| Feature | `beads-toml` | `beads-edn` | `pim-process-edn` |
| --- | --- | --- | --- |
| Envelope | TOML table | Single EDN map | `(pim HEADER (namespace NS {:app process} (process P PROPS FORMS...)))` |
| Version and type | `version = 1`, `type = "workflow"` | `:version 1 :type "workflow"` | `:format :pim/document :version 1 :role :definition :id "..."` |
| Source identity | `formula` string | `:formula` string | Header ID, namespace and process symbols |
| Descriptive text | Optional string `description` | Optional string `:description` | Required process title, required task title |
| Parameters | Optional `[vars.NAME]` | `:vars {"NAME" {...}}` | Optional `:parameters {:NAME {:type :string ...}}` |
| Required or default | `required = true` or `default = "..."` | `:required true` or `:default "..."` | `:required true` or `:default "..."` |
| Steps | Nonempty `[[steps]]` with string `id`, `title`, optional `description`, optional `needs` string array | `:steps` nonempty vector with keyword field keys, string IDs, titles, descriptions, vector of string needs | One start, one end, titled agent tasks, named sequence flows |
| Interpolation | `{{name}}` in title/description, recorded as use sites | Same | Titles are literal strings, no substitution by native reader |
| Parallel split/join | Independent siblings, all listed `needs` | Same | Single connected chain only |

Required/default modes are exclusive, including empty-string defaults. The checked graph keeps templates unbound. Map keys are unique. EDN uses a bounded non-evaluating reader with keyword/symbol/string and list/vector distinctions, comments and supported string escapes. The profile rejects reader tags, discards, quote/evaluation constructs, unsupported forms and extra keys. Native declaration order is independent of flow order. The task-to-task flow `FROM -> TO` maps to the latter task needing the former; start/end flows remain provenance. Agent role strings are preserved as data.

The profile excludes `depends_on`, compose and branch/bond points, dynamic bonding, children, gates, loops, expansion, phase/ephemeral flags, arbitrary executors, native routing, explicit and implicit parallel gateways/splits and native input/result/output contracts outside the listed string parameters. Beads source revisions and eventual execution provenance are durable. Vapor/wisp collection, squash, promotion and dynamic attachment are outside this profile. Richer PIM documents such as `examples/review-processes/plan-review.edn` exceed it.

## Repeatable example

Run the service using the disposable `scripts/postgres` harness or a configured PostgreSQL instance, with `BPIM_BASE_URL`, `BPIM_DATABASE_URL`, `BPIM_CREDENTIALS` and the appropriate service bind settings. Use `uv sync --locked`, then `uv run --locked bpim-service`. Set `BPIM_TOKEN` to the case owner's credential in the client shell.

```python
import os
from pathlib import Path
from bpim.client import Client

with Client(os.environ["BPIM_BASE_URL"], os.environ["BPIM_TOKEN"]) as client:
    case = client.create("definition-example", "Definition example")
    args = {
        "name": "checks",
        "source_id": "examples/checks.toml",
        "format": "beads-toml",
        "source": Path("tests/fixtures/definitions/checks.toml").read_bytes().decode("utf-8"),
    }
    assert client.definition_profile(case)["profile"] == "bpim.workflow-definitions/1"
    checked = client.validate_definition(case, **args)
    pin = client.publish_definition(case, "publish-checks-v1", **args)
    revision = client.get_definition(case, pin)
    assert revision["body"] == checked
    assert revision["body"]["source"] == args["source"]
    print(pin)
```

The CLI also supports `uv run --locked bpim --url "$BPIM_BASE_URL" workflow CASE_ID publish-definition --generation GENERATION --request-id KEY --data-file arguments.json` (the JSON file contains `name`, `source_id`, `format`, `source`). Read with `uv run --locked bpim --url "$BPIM_BASE_URL" show CASE_ID definition/checks --revision REV`.

## Fixture qualification

Fixtures live in `tests/fixtures/definitions`. Grammar references use [Beads d021f43ba033056bf87a02768f85747f418f96b8](https://github.com/gastownhall/beads/tree/d021f43ba033056bf87a02768f85747f418f96b8), particularly `internal/formula/types.go`, `examples/formulas/feature-workflow.formula.toml` and `quick-check.formula.toml`. PIM EDN grammar and process validation use [PIM b1ad0f6c893a0f6be811757b40f570160a0735ff](https://github.com/dixson3/pim/tree/b1ad0f6c893a0f6be811757b40f570160a0735ff), particularly `docs/pim-edn/forms.md`, ADRs 0014 and 0016, `apps/process.app.edn`, `crates/pim-document/src/process.rs`.

| Fixtures | Expected normalization |
| --- | --- |
| `checks.toml`, `checks.edn` | `repo` required string, uses at all three titles. `lint` and `test` independent, `report` needs both. Equal normalized graph, distinct digest and edition pins. |
| `linear.toml`, `linear.edn`, `linear.pim.edn` | `repo` default empty string, literal titles, `lint -> test`; same task IDs and prerequisites, native flow aliases retained. |
| `parallel-explicit.edn` | From the pinned PIM `crates/pim-document/tests/fixtures/invalid/process-parallel.edn`, with only the required profile header ID added. Rejected explicit gateway. |
| `parallel-implicit.edn` | Linear fixture with additional start-to-test flow. Rejected implicit split. |
| `namespace-lock.edn` | Adapted Momotron fixture with namespace changed to `work.lock`. Rejected namespace. |

Qualification command from bpim root: `../pim/target/debug/pim doc validate tests/fixtures/definitions/FILE.edn`. PIM checkout HEAD was `b1ad0f6c893a0f6be811757b40f570160a0735ff`, local binary version `pim 0.1.0`. Results on 2026-12-19:

| File | Exit | PIM result |
| --- | ---: | --- |
| `linear.pim.edn` | 0 | valid definition of `checks` (app process) |
| `momotron-original.edn` | 0 | valid definition of `plan-task` (app process) |
| `momotron-adapted.edn` | 0 | valid definition of `plan-task` (app process) |
| `parallel-explicit.edn` | 1 | `unsupported_bpmn_construct`, explicit `parallel-gateway` |
| `parallel-implicit.edn` | 1 | `unsupported_bpmn_construct`, implicit outflow split |
| `namespace-lock.edn` | 2 | `bad_argument`, namespace `work.lock` |

Routine BPIM tests do not require the PIM binary.

### Momotron adaptation

Original source is [Momotron fa35c61904a61dc43ceae53c408fd85e40f4d3c1](https://github.com/dixson3/momotron/blob/fa35c61904a61dc43ceae53c408fd85e40f4d3c1/skills/momotron/graph/processes/plan-task/process.edn), retained byte-for-byte as `momotron-original.edn` with the original comments. SHA-256 `66cc8ee68f7e1c430172241ced7c3639f1f65aa5e42fded204f6f017919ae358`. BPIM refuses it with field `do`, cause `unknown-field: accepts`. The separately identified `momotron-adapted.edn` has SHA-256 `daf416189aa2e2d4da75808c0383f11f2f019d9b6007c04a04254ceab3515050`. Its only substantive changes are:

```diff
-                :executor {:kind :agent :role "agents/worker.md"}
-                :accepts {:summary {:type :string :required true} :artifacts {:type :array}}})
-      (end done {:outputs {:summary {:type :string :from :do}}})
+                :executor {:kind :agent :role "agents/worker.md"}})
+      (end done)
```

The begin -> do -> done chain, role and `f1`/`f2` names survive. The required summary and optional artifacts result-validation contract and summary output projection are lost. The adapted definition was published and retrieved byte-for-byte. This demonstrates definition admission and durable retrieval only.

## Verification and milestone 2 handoff

Installed service and Python client were exercised with real disposable Podman PostgreSQL. Example pins from a separate disposable case on 2026-12-19 (these are historical evidence, the database was removed after the run):

| File | Pin ID | Revision | SHA-256 |
| --- | --- | --- | --- |
| `checks.toml` | `definition/checks` | `a20af5af-6887-4382-878f-390b95602a4b` | `a8124424b7404c0930fa667eedad8ec83669bf194e063217ce7a1888b3a8629b` |
| `checks.edn` | `definition/checks` | `ce7d59a8-d0bd-4812-b35b-4aec56eff5ac` | `b1ddbf5b8d3ffe0d541256fe20abda7e1203c063392f4210c49af522ee12d1cf` |
| `momotron-adapted.edn` | `definition/checks` | `6054d69f-fae7-46f4-adc6-5ace02ee9177` | `daf416189aa2e2d4da75808c0383f11f2f019d9b6007c04a04254ceab3515050` |

Commands and results:

- `uv sync --locked` exit 0. Existing locked dependencies suffice.
- `uv run --locked pytest -q` exit 0, first full run 20 passed in 65.53 s. Expanded full run exit 0, 31 passed in 69.03 s. Final run with declaration locators, race row-count checks and isolated output-contract refusal exit 0, 31 passed in 69.17 s, including old-data migration, claim, completion and gate tests.
- `ruff check src tests` exit 0, all checks passed. `pyright src tests` exit 0, zero errors and warnings.
- Interim expanded `uv run --locked pytest -q tests/test_definitions.py` exit 1 (9 passed, 1 failed): the pinned invalid explicit-parallel fixture lacked a header ID, so BPIM rejected it before gateway validation. Added only the header ID; targeted managed/rejection test and full suite passed.
- Initial native qualification attempt with `pim --store ladybug-memory: doc validate` exit 2 because document commands do not accept `--store`. Repeated using `pim doc validate` with results above.
- Initial manual sample-pin command `uv run --locked python -` exit 1 because the pytest database fixture's wrapped generator was called as a context manager. Repeated wrapping the generator with `contextlib.contextmanager`, exit 0, verified pins above.

The HTTP tests check dry-validation counts, exact editions across origin/format and LF/CRLF changes, history/current after restart, stable keyed and fresh-key reload, independent local IDs, concurrent same/different editions and conflicting receipt arguments, pre-commit failure with same-key recovery, reader and owner authority, generation, managed-case active-plan and pending-decision stability, and no-write rejection. The milestone 1 verified Momotron run is `issue-3-definitions/20261219-01`, attempt `50c346582ecbae48f4bfdc290fb2b06bb05460aaf552dec1ea4a163522da307f`, based on commit `500f518aa7c5454a2aee02cfc65bf0c7e244cd35` with the changes listed below. Commit/merge authority belongs to the controlling graph/operator.

Milestone 2 is implemented by the [invocation profile](issue-3-instances.md). Its original acceptance matrix follows.

| Case | Required result |
| --- | --- |
| Invoke pinned historical edition after publishing a new current edition | Execution pins requested revision and retains source provenance after restart |
| Invoke parameterized split/join | Bind declared string inputs; lint and test ready independently, report blocked until both succeed |
| Invoke with required omitted, unknown name, invalid type or unsupported target | Problem, no partial invocation or receipt; existing case remains usable |
| Invoke default-only empty string | Binding preserves empty value and supplied/defaulted provenance |
| Same pin/target and identical supplied arguments under two fresh keys | Distinct invocation IDs, independent occurrences and readiness |
| Same invocation key with omitted default replaced by explicit default | Request conflict even though effective binding is equal |
| Same key, same arguments after restart/lost reply | Original invocation pin and receipt, no duplicates |
| Two bindings of one definition | Separate title rendering and dependency sets; original source and definition graph recoverable unchanged |
| Native linear task chain | Literal titles, native role and flow provenance; no Beads interpolation |
| Cross-case pin, stale generation, worker/human invoke authority | Scope/generation/role Problem with unchanged state |
| Concurrent duplicate and conflicting invocation requests, injected pre-commit failure | Atomic invocation graph and receipt, retryable original key |
| Completion, claim and gate regression | Existing lease, acquisition, decision and active-plan semantics preserved |

Changed paths are `src/bpim/definitions.py`, `src/bpim/service.py`, `src/bpim/workflow.py`, `src/bpim/client.py`, `src/bpim/cli.py`, `tests/test_definitions.py`, the ten files under `tests/fixtures/definitions/`, and this document.
