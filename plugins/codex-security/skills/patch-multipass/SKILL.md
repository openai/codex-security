---
name: patch-multipass
description: Use Patch-Multipass only when explicitly requested to propose, independently review and refine a fix for one security finding without changing the user's checkout.
---

# Patch-Multipass

Coordinate native agents for one finding at the requested Git revision (default `HEAD`). Pin the commit and leave the user's checkout and index untouched. Use the host's sandbox and disposable workspaces outside the checkout. If independent agents or isolation are unavailable, stop and explain what is missing.

Read the [round settings](../../multi-pass/flows/latest.yaml) and [transitions](../../multi-pass/flows/graph.yaml). Resolve role prompts and the scoring rubric under `../../multi-pass/prompt/` relative to this skill. Skip `upstream_comparison`. Give each agent the pinned base, finding, execution constraints, [evidence rules](../../multi-pass/prompt/runtime/evidence.txt) and its role prompt. Where prompts mention a runtime, container or output path, use the host workspace and exchange reports in messages.

## Run a round

Start with one solver (`serial`). If the user specifies a candidate count, start that many independent solvers (`parallel`). Keep that policy throughout. Share prior rounds' evidence and feedback only with solvers and the judge.

1. **Solve.** Give each solver a separate writable copy. Capture the full diff against the pinned base, including new files, and its PR description, checks and limitations. Assign each candidate a unique four-digit hex ID. Record the Git tree ID and preserve that exact candidate for review.
2. **Review.** For each candidate, start a fresh read-only agent for each configured reviewer. Give each the same candidate tree, diff and description. Collect their assessments independently.
3. **Judge.** Give a separate read-only agent the `review_agg` prompt, rubric, candidate trees, diffs and reviews. Require a score and rationale for every ID. Select the highest score at or above `accept_thresh`, breaking ties by lowest ID. Report an existing fix only if no patch qualifies and the judge independently confirms it on the base.
4. **Continue.** Check the round limit (`max_rounds`) first, then the target score (`iter_stop_thresh`), then selection or rejection. Follow the matching transition. For `refine`, give one solver the selected candidate or the rejected serial candidate. For `restart`, give one solver a fresh base. Repeat all reviews after edits. For `reassess`, have the judge rescore each earlier proposal against the full history before selection.

## Return the result

Choose the highest qualifying score across rounds, preferring the earlier round on ties. If none qualifies, report the blockers. Replay the winning diff on a fresh copy of the base. Return the unapplied diff, PR description, score, evidence and remaining risks only if the Git tree ID matches the reviewed tree. Report any mismatch. Get separate authorization to apply, publish or close a finding.
