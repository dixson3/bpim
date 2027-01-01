# 0001. Negotiate Casefile at the provider origin

**Recorded 2027-01-01 · Accepted for the issue 7 implementation**

The Casefile maintainer owns this decision. It applies to `bpim.casefile` 1.0.0 on BDP Core 0.2.3. The [contract](../specs/casefile-v1.md) assigns stable requirements. The [manual impact review](../../conformance/CASEFILE-REVIEW.md) records the evidence boundary. The decision covers the installed interface. Release qualification remains open.

## Context

A worker can lose an acknowledgment after a child starts. A human can decide a proposal while a submission waits on the case lock. A restored case keeps its logical ID even though its address and authority change. A caller that guesses a route from an older installation, equates an open run with a live lease or repeats an invocation under a new key can produce a second effect.

The provider already has an authenticated native workflow and ordinary Core resource scopes. Issue 7 requires a discoverable application contract with the same case protections. A generic consumer needs enough information to reject an incompatible installation before it submits a command. It must also be able to trace a later decision to the exact earlier evidence.

## Decision

### D1. Pin the service and the package (A1, A5)

Use the configured origin and `/casefile/`. Resolve the service descriptor, catalog and every operation there. Compare their identities, revisions, schemas, capabilities, error contracts and examples with the supported installation before calling. Reject drift, including a missing member or modified signature, before dispatch. Never follow a credential to a different origin. Package discovery is public. Data access remains authenticated.

Core supplies representation, discovery, envelope and problem rules. The provider supplies the `bpim.casefile` operations, authorization, database invariants and lifecycle. The consumer checks dispatch compatibility, maintains local intent and checks returned links. The two public supplements exercise consumer obligations. A published external interface can change the consumer admission decision only through [a new comparison](../specs/casefile-v1.md#future-pin).

### D2. Keep case identity and execution authority distinct (A2, A3)

Use one logical case ID and an exact physical address and generation. Preserve historical references. For a new protected change check the authenticated principal, affected state and current authority under the case lock. Bind command identity to the normalized intent and record its receipt in the same transaction as the effect. Check replay authorization before returning the committed result. A receipt cannot reacquire a lease. Preserve distinct worker, submitter, owner and human decisions.

### D3. Bind outputs to their producers (A2, A3, A6)

Use the mounted definition, exact plan, subject and actual attempt for each output. Decide readiness against the current generation of the guard. A human reply belongs to one request. A child result belongs to one binding. Protect the parent transition with the matching settlement, including the terminal child and result pins. An unresolved parent stays on hold. Keep the serial continuation and interrupted caller exercises separate from the draft consumer.

### D4. Carry durable evidence through recovery (A4, A6)

Fence sealing, export verification, restore, activation and retirement with the appropriate generation, cut, digest and authority. Preserve the source history when the active address changes. Use an independently pinned inspection anchor and a read-only reader after shutdown. Preserve source keys and receipts for their own purpose. A public inspection cannot activate a destination.

### D5. Limit the claim to reproducible evidence (A1, A5)

Use an independently enumerated migration inventory and named functional checks. Distinguish generic scope observations, authenticated package behavior and ordinary application checks. Keep the separately assessed issue 6 profile and its report at their original scope. A missing witness stays open even if related provider fixtures pass.

## Alternatives considered

- **Use the native router as discovery.** Its CLI flags and headers differ from the Core request. A route list omits the operation revision, schema and replay contract. Keep the native interface for explicit migration and operator work.
- **Use ordinary scope mutations for protected records.** This loses the single transaction that checks acquisition, human authority, receipt, journal and successor. Keep ordinary scopes and the protected command path separate.
- **Start a replacement after an ambiguous response.** A second invocation with identical inputs can be legitimate. Without the original binding it can duplicate a child. Recover the original receipt or hold the attempt.
- **Distribute the private installation image for inspection.** It carries authority that an offline observer does not need. Export a verifiable public view with a separate trust anchor and restrict operator material to the restore roles.

## Consequences and limits

Negotiation requires extra reads and a coordinated profile update when declarations change. Old consumers can refuse the new installation even when an individual command would work. A caller must retain its original key, expected pins and result bytes until it can reconcile delivery. An operator must preserve the verified source and the trust material needed to examine historical cuts. The protocol establishes one durable acceptance for a matching command. External writers must independently prevent duplicate work. Synthetic cases cannot establish how a real worker session terminates.

The closed Core types and ordinary service keep their original behavior. The installed package, Rust Client, native routes, examples and independent coverage list must move together. A compatibility break requires a new version decision and fresh evidence. This is the initial Casefile ADR. It supersedes no earlier ADR. A successor must identify this record, preserve its requirement anchors and explain the migration and evidence delta.

## Evidence

Use the [member inventory and examples](../specs/casefile-v1.md#members), [native migration](../native-casefile.md), [public Client](../../src/casefile_client.rs), [router and schemas](../../src/casefile.rs), [permission review](../casefile-provider-authorization.md) and [issue 7 report](../../conformance/CASEFILE-REVIEW.md). The last document records which claims still lack a witness.
