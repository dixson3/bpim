---
name: momorun
description: Plan a milestone with Astra, run independent Astra reviews through Momotron, then dispatch Sol to implement the accepted plan. Use for an issue or a sequence of dependent milestones.
compatibility: Requires the Momotron skill and compatible PIM binding, uv, pi, acpx and access to Astra and Sol.
---

# momorun

Read the installed `momotron` skill and use its bundled `scripts/momotron.py` with `uv run`. In the commands below `momo` denotes that command. Work in the requested checkout. Resolve `scripts/` below relative to this skill. Keep planning responses and raw ACP traffic outside the published record. Momotron records the packets, structured results and acknowledgments.

## Plan with Astra

1. Confirm `momo graph binding` reports a supported binding and check the exact model IDs with `pi --list-models`. Use `magpie/codex/gpt-6.2-astra` for planning and each review, and `magpie/codex/gpt-6.2-sol` for implementation. If the calling model differs, dispatch planning to a fresh Astra session. Surface an unavailable model before assigning its work.
2. Initialize Momotron if needed. Create one named plan per milestone with `momo new NAME`. Have Astra write the epic and work items in `plan.edn` with the issue, dependencies, evidence, public entry points, tests and concrete acceptance criteria. For a design decision, include the proposed answer and cite the exact baseline and implementation evidence. Reviewers must address that answer. Pin references to any prior milestone on which the work depends.
3. Use `momo plan start NAME --actor OPERATOR`, then `momo graph plan-next NAME`. Handle one packet at a time. For `validation:review` and `validation:red-team`, give a **fresh independent Astra session** its own packet and subject revision. With the Agent tool, set `model` explicitly and leave `inherit_context` off. Ask it to inspect source evidence, record a verdict and findings using the packet contract, and write a result file. Keep other reviewers’ findings out of its prompt. Include the reviewing model in the result summary.
4. Submit each result with `momo graph plan-submit NAME --attempt ID --result FILE`. On `revision`, have Astra amend the plan and record each disposition by finding ID with `momo graph plan-revise NAME --dispositions FILE`. Run the new round on its new digest. Follow Momotron’s operator intervention rules on `blocked-human`. Dispatch implementation only when `plan-next` reports `completed` and `state: validated`, and the design question has an explicit answer.

## Implement with Sol

Set `MOMOTRON_CLI` to the absolute path of the installed Momotron skill’s `scripts/momotron.py`. From the project root run:

```sh
"$MOMORUN_DIR/scripts/execute" NAME "$PWD"
```

Set `MOMORUN_DIR` to this skill directory. The launcher pins the pi ACP agent and Sol model for both the controller and its worker. It suppresses raw ACP prompt streams from the run archive. Agent results still go through the packet’s result file. Use `momo graph observe NAME` to follow owner state, heartbeat and interventions; handle recoverable errors through Momotron’s resume semantics with the same model selection. The controller handles dispatch and close. Review its evidence and independently exercise the changed behavior from its public entry points with the requested dependencies.

## Finish each milestone

Require completed owners and passing acceptance tests. Run `momo graph publish NAME --workspace "$PWD" --refuse-drift`, then `momo graph verify RUN_DIR`. Resolve failures or relay operator decisions under the Momotron skill. Record the reviewed plan, dispositions, accepted implementation and verified run in version control according to project policy. Preserve the commit and run ID so the next plan can pin them. For sequential milestones, finish and verify each before starting the next.

## Merge and push the completed work

1. After the final milestone, use the operator-authorized target branch and remote (typically `main` and `origin`). Check `git status` and confirm the implementation, skill changes if applicable, and published records are committed on the delivery branch.
2. Fetch the remote target, switch to the local target, and update it with `git merge --ff-only REMOTE/TARGET`. Merge the delivery branch following the repository’s merge policy. Include the issue-closing reference when the merged work fulfills the issue.
3. Run the acceptance suite and project checks against the merged commit. Run `momo graph verify RUN_DIR` for each milestone delivered. Resolve any integration failures and repeat verification before pushing.
4. Push the verified target with `git push REMOTE TARGET`. If the remote advanced, fetch and integrate its commits, then repeat verification and push. Confirm the pushed commit with `git ls-remote REMOTE refs/heads/TARGET`, and report the target, commit, test results and linked issue state.
