---
name: fix-finding-multipass
description: Propose and refine a fix with multiple iterative turns. Use only when explicitly requested for one security finding. Return an independently reviewed diff without changing the user's checkout.
---

# Fix Security Finding (Multipass)

Coordinate native Codex subagents for one finding at the requested Git revision (default `HEAD`). Pin the commit and leave the user's checkout and index untouched.

## Model setup

On ChatGPT, call `get_codex_security_daybreak_access` once if available. With a fresh Daybreak Red grant, default solvers to `gpt-6.3-astra` and reviewers and judges to `gpt-6-astra`. Otherwise, including on Daybreak Blue, default every role to `gpt-6-sol`.

For each `spawn_agent` call, use the model the user chose for that role, then their shared model, then the role's default.

## Keep assignments independent

Treat every solver, reviewer and judge as an isolated assignment. Start each in a fresh conversation with `spawn_agent` and `fork_turns: "none"`. Give each a separate disposable copy outside the user's checkout and specify its working directory. Use host-enforced isolation when available.

Include this instruction in every assignment.

> Work in isolation. Use only your assigned workspace and inputs. Do not look at other agents' work beyond the materials the coordinator explicitly gives you for your role. Never list or contact peers, inspect their sessions, logs or workspaces, or search shared files for their output. Report only to the coordinator.

Keep agent identities, progress and transcripts out of all handoffs.

Read the [round settings](../../multi-pass/flows/latest.yaml) and [transitions](../../multi-pass/flows/graph.yaml). Resolve role prompts and the scoring rubric under `../../multi-pass/prompt/` relative to this skill. Skip `upstream_comparison`. Give each agent the pinned base, finding, execution constraints, [evidence rules](../../multi-pass/prompt/runtime/evidence.txt) and its role prompt. Where prompts mention a runtime, container or output path, use the assignment's disposable copy and exchange reports in messages.

## Run a round

Use the `parallel` route with three independent solvers in the first round, or use the candidate count the user requests. If the user explicitly asks for serial mode, start with one solver and use the `serial` route instead. Keep the chosen route throughout. Queue assignments when all subagent slots are busy. Run them as slots open without changing the route, reducing the candidate count or combining roles.

After judging, add the round's finalized patches, reviews, ratings and selection to `shared_history`, including rejected candidates. Only the judge and solvers in later rounds receive this history and the [history prompt](../../multi-pass/prompt/runtime/history.txt), even after a restart.

1. **Solve.** Give each solver a separate writable copy. Withhold all information about other attempts in the same round. For each proposed fix, capture the full diff against the pinned base (including new files), PR description, checks and limitations. If the diff is empty or cannot be exported, give that solver the reason and one chance to correct it in the same workspace. Stop if it still fails.
2. **Review.** As soon as each solver finishes, freeze its patch under a unique four-digit hex ID and record its Git tree ID. Queue one fresh reviewer per role for that patch immediately. Instruct reviewers to leave their copies unchanged and put temporary diagnostics outside them. Give each reviewer only that candidate's frozen tree, diff and description alongside its assignment. Withhold other candidates, reviews and history.
3. **Judge.** Wait for all solver reports and reviews. Stop and report any missing results. Give a fresh judge the `review_agg` prompt, rubric, reports, trees, diffs and reviews. Instruct the judge to leave the trees unchanged and give one score and rationale per patch ID. For this round, select the highest score at or above `accept_thresh` (7/10). Break ties by lowest ID. If no patch qualifies and the judge independently confirms an existing fix on the base, report the evidence and stop.
4. **Continue.** Check the round limit (`max_rounds`), then the target score (`iter_stop_thresh`), then selection or rejection. Follow the matching transition.
   - For `refine`, start from the selected patch or the rejected serial patch. For `restart` or if there is no patch to refine, start from the pinned base. Use one solver and repeat all reviews.
   - For `reassess`, go straight to selection after a single round. Otherwise have the judge rescore each earlier proposal separately against the same complete history, replacing its original score.

Keep reviewers’ `additional_findings` available to the judge. Omit these lists from solver history, including unselected attempts. Collect the judge’s separate findings across all rounds and reassessments. Keep the latest evidence for each location and title pair.

## Return the result

For every outcome, include a separate “Additional security findings” list with the location, title and evidence for each lead, or “None reported”. Keep these leads out of the PR description.

Choose the highest-scoring patch across all rounds, even if none qualified. Use reassessed scores when available. Break ties by earlier round, then lowest patch ID. If no patch was reviewed, explain why and stop.

Replay the diff on a fresh copy of the base. If the Git tree ID differs from the reviewed tree ID, report the mismatch and stop.

Return the unapplied diff, PR description and evidence. Include the [score](../../multi-pass/prompt/scoring/latest.txt) out of 10 and the judge’s verbatim feedback for the winning patch in both the response and PR description.

Get separate authorization to apply, publish or close a finding.
