# Casefile work consumer 1.0.0 — live smoke scope

This test package builds a Rust subprocess against the public `bpim` crate. A separate Node program checks the live protocol. Neither program opens the database. The provider owns the cut, definitions, actual assignments, attempts, work and accepted results. The driver uses restricted local routing and acquisition pins to reconstruct a command. Use an empty, operator-controlled directory for locators and keep it private. Treat full protocol replies as sensitive. The checker prints operation names and field names only.

## Provenance and inputs

The consumer story follows [PIM issue 126](https://github.com/dixson3/pim/issues/126) and the portable work scenario of [Momotron issue 49](https://github.com/dixson3/momotron/issues/49). The versioned files under `inputs/` are byte copies of the public `tests/fixtures/definitions` inputs in bpim at `c7cb8788402dd5207d3cb99a307203385ab43d16`. The original process comes from `dixson3/momotron` revision `fa35c61904a61dc43ceae53c408fd85e40f4d3c1`. The adapted process is the previous strict-format control. The two plans and review mount are the three files from the sibling `casefile/` fixture directory. Both projects are MIT licensed, copyright 2026 James Dixson. See the repository [license](../../LICENSE). The synthetic owner pair, role observations and response assertions are from this test package. The role strings are labels and never cause a file or subprocess to run. `inputs/SHA256SUMS` pins the complete five-file input set. The adapted control is included for comparison. The smoke command uses the original leaf, both plan editions and the shared review.

## Local reproduction

Use a disposable PostgreSQL 16 installation and an installed `bpimd` from this checkout. Run from the workspace root with Rust 2024 tooling and Node 24. See the [local provider setup](../../README.md) for `scripts/postgres start` and `scripts/postgres stop`. Use an isolated socket, a unique test container name and a loopback HTTP origin. Install the binaries into a temporary prefix on PATH with `cargo install --locked --debug --path . --root "$prefix"`. Configure five synthetic identities, `owner`, `worker`, `outsider`, `reviewer` and `second`, with distinct freshly generated credentials in `BPIM_CREDENTIALS`. Set `BPIM_HUMANS` to `["reviewer","second"]`. Run the service using its application role. The checker needs the following environment in a separate shell at the same origin.

| Variable | Value |
| --- | --- |
| `BPIM_BASE_URL` | Live provider origin |
| `BPIM_TOKEN` | Synthetic owner credential |
| `STORY_WORKER` | Worker credential |
| `STORY_SUBMITTER` | Outsider credential for the named submitter |
| `STORY_REVIEWER` | Reviewer credential |
| `STORY_ACTOR` | `worker` |
| `STORY_INPUTS` | Absolute path of `conformance/consumer-v1/inputs` |

```sh
set -eu
root=$PWD/conformance/consumer-v1
(cd "$root/inputs" && sha256sum -c SHA256SUMS)
cargo build --locked --manifest-path "$root/Cargo.toml" --target-dir "$PWD/target"
node "$root/check.mjs"
```

Each run creates a new synthetic case. Stop the service and remove the disposable database after the exercise. If a process is terminated before its exit handler, remove only the corresponding private scratch directory. No external model, orchestration runtime, private package checkout or reference implementation is required by this command.

The stream consumes one version-one JSON request per line. The request has an increasing integer `id`, an `op` and an object `args`. Match `id` on both branches of the reply. The `ok` flag selects `result` or `error`. Bound calls by a caller deadline as well as the driver's 15-second dispatch timeout. End a session with `close` or input EOF. Configure `STORY_REQUIRE_REVISION` to constrain the live catalog digest. New work requires a successful live discovery check. The driver does not switch to a different backend on a service error.

## Evidence boundary

`check.mjs` checks the happy work path, retained packet digest and same-process replay of the public acknowledgment with an unchanged process checkpoint. This is partial work. It does not establish the full protocol, backend compatibility matrix, fault attribution for missing declarations, bounded retries, independently recovered lost responses, the human generation story or offline evidence acceptance. The live synthetic fixture has a fixed owner graph and one acquisition locator per case. Use no production inputs. A smoke success must not be used as the complete #126 verdict or a baseline comparison.
