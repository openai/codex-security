# Did a flagged request reach the vulnerable build?

This prototype investigates [CVE-2019-10744 in Lodash](https://github.com/advisories/GHSA-jf85-cpcp-j695).
It links a WAF alert to a handler, image digest and Git commit. The case
shows what changed the priority, what is still unknown and whether a patch
is ready to review. It adds no public CLI command.

## Try it in two minutes

Use Node 24.2+, Git and a built checkout of this branch. See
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
  separate checkout. The reviewer must select an actionable finding that
  cites the same snapshot and call site on the target build. Otherwise the
  workflow withholds the patch. Review `proposal.diff`, run regression tests
  and check deployment separately. The prototype never publishes a PR.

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
The HTTPS tests use OpenSSL.

```sh
pnpm --dir sdk/typescript install --frozen-lockfile
pnpm --dir plugins/codex-security/mcp-app install --frozen-lockfile
pnpm --dir sdk/typescript run build
node --test examples/splunk-activity/*.test.mjs
```

In a separate replay check, the proposed regression test failed on 4.17.11
and passed on 4.18.1. That reproduces the bug locally. It says nothing about
whether a production request succeeded.

The tests exercise real CLI, MCP and HTTPS boundaries with synthetic
providers and events. A production Splunk tenant and a successful
end-to-end authenticated model run remain unverified.
