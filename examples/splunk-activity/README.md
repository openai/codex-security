# Did a flagged request reach the vulnerable build?

The Codex Security skill joins a flagged request to a handler, image digest
and commit. Existing validation and patch workflows handle code review and
remediation. No new public CLI command is required.

## Start in Codex

[Install the skill](../../docs/agent-workflows.md#check-for-activity-in-splunk)
from this branch. Try this in a new chat.

> $check-for-activity Try the sample. Compare reached and filtered. Review
> the affected build and, after a second review, propose and test a patch.

The sample needs Node 24.2+ and Git. It creates a disposable repository
with [CVE-2019-10744 in Lodash](https://github.com/advisories/GHSA-jf85-cpcp-j695).
Inspect just the hunt without an agent or SDK with this command.

```sh
node plugins/codex-security/skills/check-for-activity/scripts/sample.mjs reached
```

Open index.html in the returned case directory. Repeat with `filtered` (hidden handler records), `denied`
(exit 2) or `quiet`. Only the completed quiet search can say there were
no matches. Other CVEs need an approved detector and separate version
assessment. See the [input contract](../../plugins/codex-security/skills/check-for-activity/inputs.md).

## Use a real Splunk instance

The [Enterprise lab](ENTERPRISE.md) indexes five synthetic events and runs
the same hunt under three roles. In the trial all jobs finished without
warnings. A role hiding WAF records would previously have produced a
false negative. The skill now compares returned counts against an
independent inventory. A missing or mismatched count means Partial.
A handler hit can still justify faster remediation.

## Replay a scripted CLI investigation

Use a [Node version supported by the SDK](../../sdk/typescript/package.json),
such as 22.22.2 or 24.15+, Git and a built checkout of this branch. See
[setup and tests](#setup-and-tests) for a fresh checkout.

```sh
node examples/splunk-activity/demo.mjs CVE-2019-10744 --interactive --mcp
```

Choose **reached**, approve the replay and preview the patch. Open
`index.html` in the printed case directory. Then try **gap**.

| Evidence in the first run             | What changes                                                                        |
| ------------------------------------- | ----------------------------------------------------------------------------------- |
| r1 blocked at the edge                | No backend build assigned.                                                          |
| r2 reached orders-a on Lodash 4.17.11 | Expedite review. Investigate impact and check whether the fixed build can roll out. |
| r3 reached orders-b on Lodash 4.18.1  | Exclude this request from the case for orders-a.                                    |

Without handler logs, r2 is unresolved. A quiet window or missing evidence
does not lower priority. Even with handler logs, **exploitation success is
unknown**. These sources cannot show that the trigger reached `defaultsDeep`
or changed an object prototype.

The replay creates a disposable Git checkout and runs [`cs validate session`](../../sdk/typescript/docs/validation-session.md)
with a frozen advisory, source citations and a hunt receipt. Its assessment and
diff are **scripted**. The report says `not_reviewed`. Omit `--mcp` for
direct replay, or `--interactive` for a repeatable run. Other scenarios are
`blocked` and `quiet`.

## Run the investigation with your own inputs

Start with the replay files to learn the input format. Set `CASE` to the
directory printed by the demo.

```sh
node examples/splunk-activity/hunt.mjs CVE-2019-10744 \
  --repo "$CASE/orders-api" --inventory "$CASE/inventory.json" \
  --export "$CASE/export.json"
```

- **Live search.** Replace `--export FILE` with `--profile FILE`. Review the
  search and type the HTTPS origin to approve dispatch. Read the [Splunk
  setup guide](SEARCH.md) before using real data.
- **Independent code review.** Add `--review` to run `cs validate` against
  the pinned commit. This requires public advisory lookup and a configured
  model provider. Source excerpts and case evidence can reach the provider.
- **Patch preview.** Add `--review --propose` to authorize `cs patch` in a
  separate checkout and a read-only `cs verify-fix` in another. Standard
  verification allows runtime checks. Use trusted repos only. The reviewer
  must cite the whole hunt and exact call site for this build and window.
  The verifier must return `fixed` with evidence for an unchanged candidate.
  Inspect `verification.json` and the digest of `proposal.diff`. Confirm
  which tests ran. Check rollout separately. The prototype never publishes a PR.

## Inspect the evidence from Codex

In the target checkout, inspect the new case's `codex-override.txt`. Set
`RESULT` to that case directory. Use a shell without Splunk credentials.

```sh
codex -c "$(cat "$RESULT/codex-override.txt")"
```

Ask Codex to preview the hunt, check activity, cite the build and explain
which observations it excluded. The MCP tool serves a snapshot pinned by
hash. It cannot run another search. The terminal owns the REST token.
For an analyst who needs broader pivots, use Splunk's own
[MCP server](https://help.splunk.com/en/splunk-cloud-platform/mcp-server-for-splunk-platform/2.2/use-and-manage-mcp-server-tools/run-saved-search)
or [search skill](https://github.com/splunk/splunk-agent-skills/blob/main/skills/splunk-search/SKILL.md).

## Setup and tests

From the repository root, install the locked dependencies and build the SDK.
The HTTPS tests use OpenSSL. The terminal approval test on Unix needs Python 3.

```sh
pnpm --dir sdk/typescript install --frozen-lockfile
pnpm --dir plugins/codex-security/mcp-app install --frozen-lockfile
pnpm --dir sdk/typescript run build
node --test examples/splunk-activity/*.test.mjs
```

The default suite uses local fixtures, including a simulated Splunk REST
service. With Codex CLI 0.163+ installed it also checks skill discovery
and calls the MCP tool through Codex. The Enterprise lab runs separately.
