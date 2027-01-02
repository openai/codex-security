# Which files still need a review?

Ask Codex **“Plan a thorough security scan of HEAD. Show me the board and the files you can’t review before starting any workers.”** Planning is local and makes no model calls. If the plan lists 500 files, you can stop after ten reviews, close Codex and come back to the same 500-file list.

To try it on a small target, copy the [photo pickup fixture](../../../examples/intent-audit/README.md) into a fresh Git repository and commit it. Then ask **“Run up to eight reviews on this board with two workers. Show me any findings and list the remaining gaps.”**

## Plan the scan

Call `plan_codex_security_thorough_scan` with the authorized repository’s absolute path, a local Git ref or commit, and a fresh request ID. For a scoped scan, pass literal repository-relative paths in `scope`. Preserve supplied security context in `userContext`. To recover a lost reply, retry with the same ID and arguments.

Show the user the resolved commit, scope, board ID, file count and any limits on coverage. The board includes every in-scope path at that commit, including unsupported entries. Uncommitted changes and paths outside the scope are absent from the worker snapshot. For investigations that cross components, include their callers and dependencies in scope.

## Run or resume

Before launching workers, follow the [account access advisory](../../../references/access-advisory.md) when available. Preserve any provider refusal in the report and show which ticket it affected.

Call `run_codex_security_thorough_scan` with the saved board ID. Set `maxReviews` to the number of additional attempts the user authorized for this call. If no budget was specified, start with up to eight attempts and tell the user how many you scheduled. Each attempt uses at most one model turn. Failed attempts, threat modeling, validation and attack-path analysis all draw from this budget. Leave `concurrency` at one unless the user requests parallel reviews.

A repository with 500 reviewable files takes at least 501 turns to cover. Allow scratch space for a copy of the scoped source. Review workers can list, search and read the pinned source. They receive no shell or scan administration tools. File reviews wait for the threat model. A suspicious path creates a validation ticket. A confirmed candidate proceeds to attack-path analysis before it can appear as a finding.

To continue after an interruption or budget stop, use the same board ID. The host reopens the pinned commit and checks its identity and read permissions. Accepted reports survive a restart. A different commit gets a fresh board, even for unchanged files whose callers or security assumptions may have changed.

## Check what a file assumes about its callers

In the [photo lab](../../../examples/intent-audit/fixture/src/labels.mjs), `pickupLabel(order)` returns a pickup code. To keep the code private, each caller must check that the order belongs to the customer. A reviewer can ask **“Does every route check ownership before calling pickupLabel?”** The [desk](../../../examples/intent-audit/fixture/src/desk.mjs) checks ownership. The [kiosk](../../../examples/intent-audit/fixture/src/kiosk.mjs) checks only that the customer has a session. The kiosk is a counterexample.

Under **Assumptions** in a file report, expand a condition to see where the code relies on it and what would happen if it were false. A **Supported** entry includes the evidence that settled it. **Follow-up requested** means the reviewer opened an **Assumption challenge** ticket. Each attempt to answer it uses one review from the budget. A file can have no material assumptions to report.

Select **Awaiting assumption review** on the board for pending or held tickets. Open a ticket to read the question, then check **Latest report** for the answer.

| Answer | What to inspect |
| --- | --- |
| Evidence supports the assumption | The cited code and the reviewer’s explanation of why the condition holds. The ticket closes without opening a finding. |
| Counterexample found | The route that violates the condition. Follow the link to check the validation ticket’s status. A counterexample still needs validation and attack-path analysis before it can become a finding. |
| Question still unresolved | The evidence the reviewer needs. If a caller is outside the snapshot, include it in the scope of a new plan. |

For a list that includes answered questions, use the `challenges` view of `get_codex_security_thorough_scan`. It lists questions sent for a separate review. The summary reports their total and how many remain unresolved. Plans created before assumption challenges keep their original workflow and return `null` for both counts. To use challenges on the same commit, create a new plan.

## Report findings and gaps

Call `get_codex_security_thorough_scan` for the board. Reportable instances can share a root cause. Group those instances when describing distinct vulnerabilities. Use the `findings` view for reportable issues and `gaps` for unresolved challenges, unfinished reviews or unknown function counts. Follow `nextOffset` and pass the same cursor in `atCursor` across pages. Restart from the first page if the board changes.

Lead with reportable findings and **reviewed files / files in scope**. When the scan is incomplete, say what prevented completion and name the affected paths. If file reviews are waiting for the threat model, the first gap identifies its ticket. Include the commit and board ID so the next person can pick up where you stopped.

| If the report says… | What the user can conclude |
| --- | --- |
| Every file reviewed | The host observed the source reader deliver every byte of each file. It checked the worker’s line and function assessments against the pinned source. |
| Function counts unknown | Some files lack a usable parser. Report the reviewed count among known functions and identify where the denominator is unknown. |
| Workflow complete | Every planned stage finished, every challenge was answered and every candidate has a disposition. |
| Complete | All three checks passed. This establishes what each worker received and reported. Vulnerabilities can still escape detection. |

The local coordinator and store operator are trusted. Receipts are unsigned. Reconciliation checks the evidence against the pinned tree. It cannot detect a fabricated history from someone with write access to the store or prove that a reviewer understood the code.

Function enumeration supports JavaScript, TypeScript and, when a trusted Python interpreter is available, Python. Syntax errors, files beyond the 256 KiB parser limit and other languages can leave function counts unknown. The inventory gives reasons for unreachable blobs, binary files, symlinks, submodules, LFS pointers, denied paths and files beyond the 8 MiB review limit. A worker that exhausts its context or defers evidence leaves a visible gap.

## When progress stops

If the provider declines a review, Run returns a tool error. Show the user the diagnostic, the affected ticket (if a worker had claimed one), how many attempts were spent and what coverage was verified. For example, a finding from one worker stays in the report even if another worker’s file remains unreviewed. If the host could not verify coverage after the interruption, check `gaps` on the saved board before reporting totals.

| What you see | How to continue |
| --- | --- |
| Pending tickets after a budget stop | Run another batch on the same board. |
| Needs attention | Check the notice at the top of the ticket. Operators can also read Activity. After fixing the cause, resume the ticket at its current revision using the [operator guide](../../../references/agent-kanban.md#run-command-workers). |
| A candidate in Deferred | Read its explanation of the missing evidence. If the worker couldn’t see the caller, include that component in a new plan. The old board retains the original decision. |
| A file in Deferred | The worker reported a partial review. A new run can revisit it. Resuming the old board preserves that report and continues its other tickets. |
| A path in Unsupported | Check the recorded reason. Additional workers cannot resolve an inaccessible Git object. |
| No ready tickets | Check `gaps`. The next ticket might be waiting for a prerequisite or already claimed. |

## Open the board

Results stay in the local store returned by the tool. To inspect tickets while workers run, start the [board viewer](../../../references/agent-kanban.md#start-locally) with that store as its data directory and a secret operator token. On the board, select **Findings** to inspect severity, impact and source citations. **Awaiting file review** takes you straight to the backlog. Open a ticket’s history to see what earlier reviewers reported.

This experimental mode reports through its board. It leaves the Workbench Scans list and Cloud unchanged.
