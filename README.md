# bpim

`bpim` is a greenfield prototype for managing Casefiles over the Beads Protocol (BDP) with PostgreSQL. A Casefile records how a team resolved one request, such as a GitHub or Jira story. It keeps successive plan revisions, worker attempts, decisions and evidence together. The repository currently contains the design baseline and implementation backlog. The first runnable milestone is a client that creates, discovers and reopens two authorized Casefiles on one PostgreSQL database. [First milestone](https://github.com/dixson3/bpim/issues/1)

## Design

Each Casefile gets one versioned BDP scope. A registry outside the case scopes maps a stable case ID to its endpoint, lifecycle generation and eventual archive. Workers can discover eligible cases through the registry. The owning scope grants each claim and validates its attempt when the worker submits evidence.

For example, a worker might report a failed integration test against a specific commit. Accepting the result records the evidence and links a plan amendment to the failed attempt. The next worker can see why a fix and a new test were added. At closure, the service seals the scope, exports its durable history with a portable EDN manifest, verifies restoration, and conditionally retires that generation. The registry retains the archive location after the live case data is released.

| Component | Responsibility |
| --- | --- |
| BDP provider on PostgreSQL | Resource and relationship revisions, transactions, claim operations and history transfer. The prototype will test provider support and identify required extensions. |
| bpim client and service package | Case discovery and lifecycle, formula loading, plan and attempt identity, guarded resolution, evidence and portable archives. The client drives the ready/claim loop. The provider enforces case rules inside its write transactions. |
| Momotron | Standard procedures for planning, review, testing, integration and cleanup. It dispatches tools and agents and records their results through the client. |

## Protocol reference

The reference is **`dixson3/bdp`**, the `gastownhall/bdp` fork. The starting revision is `8d9cab6765af898f67e88cd91fd2e09aa3767eaa`. Track package extensions separately from changes to Core and test them against this pin. The design comparison and provider evidence are recorded in the PIM RFC. [BDP fork](https://github.com/dixson3/bdp) · [Pinned specification](https://github.com/dixson3/bdp/tree/8d9cab6765af898f67e88cd91fd2e09aa3767eaa/specs/generated) · [PIM RFC](https://github.com/dixson3/pim/issues/125)

## Implementation sequence

1. [Provision and discover Casefile scopes](https://github.com/dixson3/bpim/issues/1). Establish persistence, authorization and isolation on PostgreSQL.
2. [Claim work and accept evidence](https://github.com/dixson3/bpim/issues/2). Exercise concurrent claims, handoff, retry and review-driven plan amendment.
3. [Load and instantiate workflow formulas](https://github.com/dixson3/bpim/issues/3). Cover Beads TOML, Beads formulas expressed in EDN and native PIM EDN, with explicit issue-graph and process targets.
4. [Seal, archive, restore and retire a case](https://github.com/dixson3/bpim/issues/4). Verify history, evidence and acknowledgments before releasing live storage.
5. [Run a Momotron story and evaluate compatibility](https://github.com/dixson3/bpim/issues/5). Compare greenfield and existing PIM integration using the same fixture and identify any necessary protocol changes.

## License

[MIT](LICENSE), copyright 2026 James Dixson.
