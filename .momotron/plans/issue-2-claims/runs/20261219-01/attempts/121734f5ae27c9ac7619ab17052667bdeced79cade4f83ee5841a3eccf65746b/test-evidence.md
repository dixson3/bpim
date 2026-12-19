# First Casefile execution milestone verification

Workspace baseline: `8bcb182` (accepted provider decision and claim milestone). Verified with the worker's uncommitted implementation in this workspace.

```text
$ podman info --format '{{.Host.Security.Rootless}}'
true

$ uv run --locked pytest
platform linux -- Python 3.14.11, pytest-9.2.0, pluggy-1.7.0
collected 4 items

tests/test_integration.py .                                              [ 25%]
tests/test_workflow.py ...                                               [100%]
============================== 4 passed in 24.58s ==============================

$ ruff check src/bpim tests
All checks passed!

$ git diff --check
[exit 0, no output]
```

The real HTTP integration tests exercised these outcomes.

- `test_casefile_lifecycle`: existing #1 isolated creation, repeat keys, concurrent creation, rollback and recovery, persisted Core show and pinned OpenAPI wire validation.
- `test_workflow_claims`: case-local grants and membership, candidate discovery and CLI reads, owner and worker permission boundaries, missing/foreign references, duplicate dependencies and cycles, stale and blocked candidates, independently authenticated claim race with exactly one acquisition, authorized heartbeat and token/attempt refusal, historical plan/input/guidance reads, expiry and reacquisition by different and same principals, live handoff with original release replay and fresh-key refusal, delayed heartbeat refusal, atomic pre-commit failure and retry, raw write route refusal, deliberately lost claim and heartbeat responses recovered with original identity/deadline after restart and expiry, changed-argument conflicts, generation fencing before receipt lookup, and a new-generation acquisition with a fresh token.
- `test_heartbeat_checks_clock_after_case_lock`: PostgreSQL observed the heartbeat waiting on the registry case lock before its deadline. The test released the lock after `clock_timestamp()` passed the deadline and verified refusal with unchanged deadline and one retained attempt.
- `test_initialize_migrates_existing_case`: persisted #1 schema and rows restored before initialization, original case descriptor and exact revision preserved, history backfilled, CLI setup operations and subsequent worker claim succeeded.

Test evidence contains command results and assertions only. It omits database connection strings, bearer credentials, grant tokens and private receipt bodies. The accepted design for completion and human-gated amendment is recorded in `docs/issue-2-provider.md`. Their implementation and integration tests remain the second milestone.
