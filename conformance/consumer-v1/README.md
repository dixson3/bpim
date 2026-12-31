# Casefile work consumer 1.0.0 — live work and recovery

This test package builds a Rust subprocess against the public `bpim` crate. A separate Node program checks the live protocol. Neither program opens the database. The provider owns the cut, definitions, actual assignments, attempts, work and accepted results. The driver uses restricted local routing and acquisition pins to reconstruct a command. Use an empty, operator-controlled directory for locators and keep it private. Treat full protocol replies as sensitive. The checker reports the scenario and discovered catalog revision. Keep failure output in private scratch.

## Provenance and inputs

The consumer story follows [PIM issue 126](https://github.com/dixson3/pim/issues/126) and the portable work scenario of [Momotron issue 49](https://github.com/dixson3/momotron/issues/49). The five EDN files under `inputs/` are byte copies of the public `tests/fixtures/definitions` inputs in bpim at `c7cb8788402dd5207d3cb99a307203385ab43d16`. The original process comes from `dixson3/momotron` revision `fa35c61904a61dc43ceae53c408fd85e40f4d3c1`. The adapted process is the previous strict-format control. The two plans and review mount are the three files from the sibling `casefile/` fixture directory. Both projects are MIT licensed, copyright 2026 James Dixson. See the repository [license](../../LICENSE). The synthetic owner pair, role observations and response assertions are from this test package. The role strings are labels and never cause a file or subprocess to run. `inputs/SHA256SUMS` pins the five definitions, three synthetic role documents and sample artifact. The adapted control is included for comparison. The live command uses the original leaf, both plan editions and the shared review.

The two plans and the review are pinned at this repository's delivery revision. Compare each to `tests/fixtures/definitions/casefile/` here. The two process files alone use the earlier upstream revision above. The synthetic Markdown and note are MIT licensed under the repository license, copyright 2026 James Dixson. The checker hashes the note and includes its digest in the submitted report. It checks the input inventory against the versioned manifest before launching any driver.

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
