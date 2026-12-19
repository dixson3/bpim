---
name: momorun
description: Plan a milestone with Astra, run independent Astra reviews through Momotron, then dispatch Sol to implement the accepted plan. Use for an issue or a sequence of dependent milestones.
compatibility: Requires the Momotron skill and compatible PIM binding, uv, pi, acpx and access to Astra and Sol.
---

# momorun

Read the installed `momotron` skill and use its bundled `scripts/momotron.py` with `uv run`. In the commands below `momo` denotes that command. Resolve `scripts/` relative to this skill. Keep planning responses and raw ACP traffic outside the published record. Momotron records the packets, structured results and acknowledgments.

## Start in a dedicated worktree

Every new delivery gets its own named task branch and linked Git worktree before `momo init`, planning, or edits. Use the requested repository to locate the authorized remote and target branch. Check `git worktree list --porcelain` for active sessions. Choose a unique branch and an unused absolute worktree path outside the primary checkout. For an existing run, locate its original branch and worktree and resume there so its live Momotron store remains available.

```sh
git fetch "$remote"
git worktree add --no-track -b "$delivery" "$worktree" "$remote/$target"
cd -- "$worktree"
```

Run all planning, review, Sol dispatch, recovery, tests, publication and delivery commits from this worktree. Give every agent its absolute path as the working directory and resolve packet and result paths there. Reuse the same branch and worktree for sequential milestones in this delivery. Leave the primary checkout and other sessions' branches, files, indexes and live stores alone.

## Plan with Astra

1. Confirm `momo graph binding` reports a supported binding and check the exact model IDs with `pi --list-models`. Use `magpie/codex/gpt-6.2-astra` for planning and each review, and `magpie/codex/gpt-6.2-sol` for implementation. If the calling model differs, dispatch planning to a fresh Astra session. Surface an unavailable model before assigning its work.
2. Initialize Momotron if needed. Create one named plan per milestone with `momo new NAME`. Have Astra write the epic and work items in `plan.edn` with the issue, dependencies, evidence, public entry points, tests and concrete acceptance criteria. For a design decision, include the proposed answer and cite the exact baseline and implementation evidence. Reviewers must address that answer. Pin references to any prior milestone on which the work depends.
3. Use `momo plan start NAME --actor OPERATOR`, then `momo graph plan-next NAME`. Handle one packet at a time. For `validation:review` and `validation:red-team`, give a **fresh independent Astra session** its own packet and subject revision. With the Agent tool, set `model` explicitly and leave `inherit_context` off. Ask it to inspect source evidence, record a verdict and findings using the packet contract, and write a result file. Keep other reviewers’ findings out of its prompt. Include the reviewing model in the result summary.
4. Submit each result with `momo graph plan-submit NAME --attempt ID --result FILE`. On `revision`, have Astra amend the plan and record each disposition by finding ID with `momo graph plan-revise NAME --dispositions FILE`. Run the new round on its new digest. Follow Momotron’s operator intervention rules on `blocked-human`. Dispatch implementation only when `plan-next` reports `completed` and `state: validated`, and the design question has an explicit answer.

## Implement with Sol

Set `MOMOTRON_CLI` to the absolute path of the installed Momotron skill’s `scripts/momotron.py`. From the root of the delivery worktree run:

```sh
"$MOMORUN_DIR/scripts/execute" NAME "$PWD"
```

Set `MOMORUN_DIR` to this skill directory. The launcher pins the pi ACP agent and Sol model for both the controller and its worker. It suppresses raw ACP prompt streams from the run archive. Agent results still go through the packet’s result file. Use `momo graph observe NAME` to follow owner state, heartbeat and interventions; handle recoverable errors through Momotron’s resume semantics with the same model selection. The controller handles dispatch and close. Review its evidence and independently exercise the changed behavior from its public entry points with the requested dependencies.

## Finish each milestone

Require completed owners and passing acceptance tests. Run `momo graph publish NAME --workspace "$PWD" --refuse-drift`, then `momo graph verify RUN_DIR`. Resolve failures or relay operator decisions under the Momotron skill. Record the reviewed plan, dispositions, accepted implementation and verified run in version control according to project policy. Preserve the commit and run ID so the next plan can pin them. For sequential milestones, finish and verify each before starting the next.

## Merge and push the completed work

1. After the final milestone, use the operator-authorized target branch and remote (typically `main` and `origin`). Check `git status` and confirm the implementation, skill changes if applicable, and published records are committed on the delivery branch.
2. Fetch the remote target and integrate in a separate temporary worktree at the fetched commit. `integration` is an unused absolute path outside every existing checkout. This works even when the target branch is checked out by another session.

   ```sh
   git fetch "$remote"
   git worktree add --detach "$integration" "$remote/$target"
   cd -- "$integration"
   git merge --no-ff "$delivery"
   ```

   Follow repository merge policy and include the issue-closing reference when applicable. Resolve ordinary conflicts and run the acceptance suite, project checks and `momo graph verify RUN_DIR` for each delivered milestone in this integration worktree.
3. Push the verified commit with `git push "$remote" "HEAD:refs/heads/$target"`. If another session advanced the remote, fetch the new target, integrate it and repeat the checks before retrying the ordinary push. Confirm the published tip with `git ls-remote "$remote" "refs/heads/$target"`.
4. After a verified push, check both worktrees for remaining work and confirm `git merge-base --is-ancestor "$delivery" HEAD` from the integration worktree. Remove the clean delivery worktree, run `git branch -d -- "$delivery"` from the verified integration commit, then leave the integration directory and remove its worktree. Scope cleanup to this delivery. Preserve worktrees on failure or when they contain uncommitted work. Report the published commit, verification, cleanup and linked issue state. The session using the primary checkout controls when it updates its local target branch.
