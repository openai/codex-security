# Lead-driven repository scan

Use the registered target, exclusions, inherited policy, knowledge, reviewer feedback, rubric and investigation allowance. Follow the [source, policy, secret and severity rules](../../../references/core-scan.md#source-and-policy) and [registered scan handoff](scan-results.md). Work read-only and offline. Never run the target, install packages, use credentials or follow links. The SDK owns finalization.

## Scout across the whole authorized source

Start the [independent auditor](../../../references/baseline-auditor.md) while you map the build, attacker roles and protected assets. They choose and investigate their own targets. Withhold the catalog and all other reviewers' hypotheses and findings from this audit.

Before consulting outside leads, list the shipped components and their security boundaries. For a library include supported public operations and the promises they make to callers. For a service include control interfaces, secondary protocols and background work. Account for plugins, optional features and the actual defaults. Checkpoint the first usable threat model. Keep it compact.

Nominate functions from two independent kinds of evidence.

1. Find where a component exercises authority or consumes an untrusted value. Who chooses the object, identity, interpreter, destination or amount of work? Find the check that should constrain that choice and a concrete sequence that could defeat it.
2. Read the names of security regression tests, guard implementations and documented guarantees. Find where other callers rely on the same guarantee. Try an adjacent operation, alternate representation or exceptional path that the protection might miss.

Group the functions by shared control. Each question needs an entry point, a protected asset and a cheap check that could rule it out.

## Work in parallel

Assign one [focused investigator](../../../references/focused-investigator.md) the most promising group of sensitive operations. Ask them to work backward to callers and expand to sibling operations. If several substantial components remain, give a second investigator a different component and its security guarantees. For a single small boundary do the focused work yourself.

Use `fork_turns: "none"`. Give every worker the scope, exclusions, inventory, policy and resolver, authorized context, supplied model and rubric, knowledge, verified search command and unchanged allowance. Keep administration in the parent. Ask each investigator to send a short first lead **while still working**. Identify the function, attacker choice and the check that could defeat it. Assign an owner to each new question. Relay a missing prerequisite or a promising caller to the investigator who can check it. Keep the independent auditor blind. Request compact evidence and counterevidence as results arrive. If delegation is unavailable, apply the briefs yourself and disclose the lack of independent review.

**Investigate the gaps yourself while workers are active.** Take the unassigned components in turn. Read their dispatch and control code. Try a concrete counterexample at each boundary before deepening a single hypothesis. Trace the full path through wrappers and implicit framework operations. Check whether an earlier defect can satisfy a missing prerequisite. Spend remaining time on still-unexamined guarantees, including those of small helpers with many callers.

Keep the investigation active while useful questions remain within the allowance. At the limit, ask workers for current evidence and let their turns finish before handing off. Respect hard limits and cancellation.

## Use a supplied catalog when present

After scouting, if `CODEX_SECURITY_LEAD_INDEX` is set, follow [the catalog review](lead-catalog.md) while the other investigations continue. Otherwise use the checkout, including its vendored code.

## Validate and report each distinct defect

Checkpoint the original evidence with a stable `candidateId` next to the pending `candidate` payload. Reuse that ID on acceptance or rejection. [Validate each broken control](../../../references/validate-scan-findings.md) once. Look for a guard or state transition that makes the alleged path impossible. If it blocks one path, check other callers before dismissing the group.

Use the [finding contract](../../../references/final-report.md). Show the attacker's actual sequence, the control that fails and the resulting impact. Anchor the affected operation, entry point or control in scope. Use repository paths as finding locations. Defer unsupported claims and narrow impact to the evidence. Record exclusions, rejected paths and unfinished work.
