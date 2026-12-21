---
name: fix-finding-multipass
description: Propose and refine a fix with multiple iterative turns. Use only when explicitly requested for one security finding. Return an independently reviewed diff without changing the user's checkout.
---

# Fix Security Finding (Multipass)

Coordinate native Codex subagents for one finding at the requested Git revision (default `HEAD`). Pin the commit and leave the user's checkout and index untouched.

## Keep assignments independent

Treat every solver, reviewer and judge as an isolated assignment. Start each in a fresh conversation with `spawn_agent` and `fork_turns: "none"`. Give each a separate disposable copy outside the user's checkout and specify its working directory. Use host-enforced isolation when available.

Include this instruction in every assignment.

> Work in isolation. Use only your assigned workspace and inputs. Do not look at other agents' work beyond the materials the coordinator explicitly gives you for your role. Never list or contact peers, inspect their sessions, logs or workspaces, or search shared files for their output. Report only to the coordinator.

Keep agent identities, progress and transcripts out of all handoffs.

Read the [round settings](../../multi-pass/flows/latest.yaml) and [transitions](../../multi-pass/flows/graph.yaml). Resolve role prompts and the scoring rubric under `../../multi-pass/prompt/` relative to this skill. Skip `upstream_comparison`. Give each agent the pinned base, finding, execution constraints, [evidence rules](../../multi-pass/prompt/runtime/evidence.txt) and its role prompt. Where prompts mention a runtime, container or output path, use the assignment's disposable copy and exchange reports in messages.

## Run a round

Use the `parallel` route with three independent solvers in the first round, or use the candidate count the user requests. If the user explicitly asks for serial mode, start with one solver and use the `serial` route instead. Keep the chosen route throughout. Queue assignments when all subagent slots are busy. Run them as slots open without changing the route, reducing the candidate count or combining roles.

After judging, add the round's patches, reviews, ratings and selection to `shared_history`, including rejected candidates. Record any `already_fixed` reports and the judge's decision and evidence. Give the full history and the [history prompt](../../multi-pass/prompt/runtime/history.txt) to later solvers and judges and to final reassessment judges. Carry the history across restarts.

1. **Solve.** Give each solver a separate writable copy. Withhold all information about other attempts in the same round. Capture the full diff against the pinned base, including new files. A patch requires a nonempty diff, PR description, checks and limitations.
   - In the first parallel round, include the [existing-fix solver instructions](../../multi-pass/prompt/runtime/solver_no_patch.txt) and request an explicit `patch` or `already_fixed` outcome. The edit and PR instructions apply to `patch`. For `already_fixed`, require a source-backed explanation, the command and observed result from a focused check, and a successfully captured empty diff. Record the report by solver slot and keep collecting the other assignments. Require a patch in serial mode and in later rounds.
   - Give a solver with an invalid or unexportable deliverable the reason and one chance to correct it in the same workspace. Stop and report the reason if it still fails.
2. **Review.** As soon as a solver submits a valid patch, freeze it under a unique four-digit hex ID and record its Git tree ID. Queue one fresh reviewer per role for that patch immediately. Instruct reviewers to leave their copies unchanged and put temporary diagnostics outside them. Give each reviewer only that candidate's frozen tree, diff and description alongside its assignment. Withhold other candidates, reviews and history.
3. **Judge.** Wait for all solver reports and all configured reviews per patch. Stop and report any missing results. Instruct a fresh judge to leave the supplied trees unchanged. Give the judge the `review_agg` prompt, rubric, reports, trees, diffs and reviews. Require `ratings` with one score and rationale per patch ID and a `selected_patch_id`. Select the highest score at or above `accept_thresh`, breaking ties by lowest ID. Use a null selection when no patch qualifies.
   - If the first parallel round contains valid `already_fixed` reports, give the judge every such report, a clean copy of the pinned base and the [existing-fix judge instructions](../../multi-pass/prompt/runtime/judge_no_patch.txt). Require a `nothing_to_patch` decision with independent evidence from the base, even when every solver reported `already_fixed` and there are zero patches to rate.
4. **Continue.** After recording the round, return `already_fixed` with the pinned commit and the judge's evidence only when the first parallel round has a supported `nothing_to_patch` decision of `true` and no patch qualifies. Otherwise check the round limit (`max_rounds`), then the target score (`iter_stop_thresh`), then selection or rejection. Follow the matching transition.
   - For `refine`, start from the selected patch or the rejected serial patch. For `restart` or if there is no patch to refine, start from the pinned base. Use one solver and repeat all reviews.
   - Both `select` and `reassess` end the repair rounds and enter final selection below.

## Return the result

After multiple rounds, assign a fresh judge to each earlier patch, including rejected and unselected patches. Give each judge that patch's exact frozen tree, diff and reviews, the rubric and the same read-only `shared_history` of all completed rounds. Require one new score and rationale for that patch ID. Use later evidence when it applies to the frozen patch. Stop and report any missing reassessment before selecting a winner.

Choose the highest qualifying score across rounds using the reassessed scores for earlier patches and the original scores for the last round. Break ties by earlier round and then lowest patch ID. If none qualifies, report the blockers. Replay the winning diff on a fresh copy of the base. Return the unapplied diff, PR description, score, evidence and remaining risks only if the Git tree ID matches the reviewed tree. Report any mismatch. Get separate authorization to apply, publish or close a finding.
