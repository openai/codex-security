---
name: fix-finding-multipass
description: Propose and refine a fix with multiple iterative turns. Use only when explicitly requested for one security finding. Return an independently reviewed diff without changing the user's checkout.
---

# Fix Security Finding (Multipass)

Coordinate native agents for one finding at the requested Git revision (default `HEAD`). Pin the commit and leave the user's checkout and index untouched. Use the host's sandbox and disposable workspaces outside the checkout. If independent agents or isolation are unavailable, stop and explain what is missing.

Read the [round settings](../../multi-pass/flows/latest.yaml) and [transitions](../../multi-pass/flows/graph.yaml). Resolve role prompts and the scoring rubric under `../../multi-pass/prompt/` relative to this skill. Skip `upstream_comparison`. Give each agent the pinned base, finding, execution constraints, [evidence rules](../../multi-pass/prompt/runtime/evidence.txt) and its role prompt. Where prompts mention a runtime, container or output path, use the host workspace and exchange reports in messages.

## Run a round

Use the `parallel` route with three independent solvers in the first round, or use the candidate count the user requests. If the user explicitly asks for serial mode, start with one solver and use the `serial` route instead. Keep the chosen route throughout.

Retain every completed round in `shared_history`, including rejected candidates. Give it and the [history prompt](../../multi-pass/prompt/runtime/history.txt) only to solvers and the judge, even after a restart.

1. **Solve.** Give each solver a separate writable copy. For each proposed fix, capture the full diff against the pinned base (including new files), PR description, checks and limitations. If the diff is empty or cannot be exported, give that solver the reason and one chance to correct it in the same workspace. Stop if it still fails.
2. **Review.** As soon as each solver finishes, freeze its patch under a unique four-digit hex ID and record its Git tree ID. Start reviews for that patch in parallel without waiting for other solvers. Use a fresh read-only agent per role to independently assess the same tree, diff and description.
3. **Judge.** Wait for all solver reports and all configured reviews per patch. Stop and report any missing results. Give one independent read-only judge the `review_agg` prompt, rubric, reports, trees, diffs and reviews. Require exactly one score and rationale per patch ID. Select the highest score at or above `accept_thresh`, breaking ties by lowest ID. Report an existing fix only if no patch qualifies and the judge independently confirms it on the base.
4. **Continue.** Check the round limit (`max_rounds`), then the target score (`iter_stop_thresh`), then selection or rejection. Follow the matching transition.
   - For `refine`, start from the selected patch or the rejected serial patch. For `restart` or if there is no patch to refine, start from the pinned base. Use one solver and repeat all reviews.
   - For `reassess`, go straight to selection after a single round. Otherwise have the judge rescore each earlier proposal separately against the same complete history, replacing its original score.

## Return the result

Choose the highest qualifying score across rounds, preferring the earlier round on ties. If none qualifies, report the blockers. Replay the winning diff on a fresh copy of the base. Return the unapplied diff, PR description, score, evidence and remaining risks only if the Git tree ID matches the reviewed tree. Report any mismatch. Get separate authorization to apply, publish or close a finding.
