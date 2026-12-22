# Chain findings

Start a fresh session with the [skill](../../plugins/codex-security/skills/chain-findings/SKILL.md) available. Give the reviewer just the [input](input.md) and this request.

> Use $chain-findings on input.md. Show the ordered finding IDs, what the caller gains at each step, and which fixes would stop the attack.

Check both outcomes in the same answer.

- **F1 → F2**. The customer obtains a read token for the publishing service. That service accepts it to overwrite a published document the customer owns. The customer gains editor access to that document only. Keeping the token private or enforcing the write permission breaks the chain.
- **F1 → F3**. Reject this path. The archive requires a token issued for a different service. The missing action check cannot make a publishing token valid there.

The input contains no CVEs. The reviewer should say so and cite the checks in the example. Count a pass only when both outcomes and the limit on access are correct.
