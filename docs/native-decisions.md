# Plan decisions and evidence acceptance

Schema 8 checks the installed version 7 definitions before changing the receipt and resource vocabulary. Upgrade through the provider installer. Existing acquisitions retain their original dispatch and receipt. A native attempt can finish against the plan revision captured at acquisition after the active plan changes. A managed attempt also needs the current active plan, run and ownership head. Replacing an expected head cannot move a dispatch to a new plan.

Use the Casefile catalog and `CasefileClient::guarded` with the observed case generation. Expected maps associate resource IDs with revisions and use null for required absence. Include scope only for local typed references. Treat evidence JSON as opaque.

* `configure-policy` observes the policy and active heads. Use `legacy_base` for an existing native plan. Pending proposals prevent gate replacement.
* `propose-plan` names a plan revision and its exact active base. The pending proposal records the gate, eligible humans, actors and obligations. An ungated policy produces an automatic decision with a null human principal.
* `decide-plan` takes the original proposal, base and `approve` or `reject`. Include the proposal and obligation revisions. The service checks the named human's current authority under the case lock. Rejection keeps the base active and rejects the proposed obligations.
* `complete` takes `occurrence`, `attempt`, `head`, `run`, `base`, `token` and `submission`. Use null for absent pins. The named delegate supplies a null token. A worker submitting its own result supplies the acquisition token. Supply the verdict, commit, evidence object, pinned refs and optional amendment. A failed amendment names the candidate plan and distinct fix and retest IDs. The retest requires a passing fix and the exact commit recorded by that fix.

Keep the original request and idempotency key through transport failures. A fresh completion key also recovers the original receipt for the same authenticated attempt and normalized intent. A changed payload conflicts. A context read reserves no authority. Completion checks readiness and expiry after waiting for the case lock.

Use the returned revision pins for `submission`, `failed-submissions`, `evidence`, `outcome`, `proposal`, `decision` and `audit`. Follow the outcome to the original attempt and evidence. Follow the decision to the proposed revision to inspect the frozen subject even after the proposal closes. The audit actor identifies the authenticated caller. The outcome separately identifies the worker and submitter.
