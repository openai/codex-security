# Compare two security reviews

The [case](case.md) is small enough to check by hand. Two tenants store a note named `plan`. Can a caller with a valid grant receive the other tenant's text? Start with one reviewer. The second exercise gives two independent reviewers the same question and holds back a test until both have submitted.

## Select the CLI

In two Bash terminals, point to the root of the **installed plugin**.

```bash
PLUGIN_ROOT=/absolute/path/to/codex-security
KANBAN_CLI="$PLUGIN_ROOT/mcp/kanban.cjs"
```

If you're using a **source checkout**, run the following from the repository root. You only need to install and build once.

```bash
PLUGIN_ROOT="$PWD/plugins/codex-security"
pnpm --dir "$PLUGIN_ROOT/mcp-app" install --frozen-lockfile
pnpm --dir "$PLUGIN_ROOT/mcp-app" run build:kanban
KANBAN_CLI="$PLUGIN_ROOT/mcp-app/.preview/mcp/kanban.cjs"
```

In both terminals, define these shortcuts. The second one extracts the ID from the CLI's JSON response so you can use it in the next command.

```bash
set -o pipefail
examples="$PLUGIN_ROOT/examples/agent-kanban"
board_cli() { node "$KANBAN_CLI" "$@"; }
board_result_id() { node -p 'JSON.parse(require("node:fs").readFileSync(0, "utf8")).id'; }
board_cli --help
```

## Review one ticket

In terminal 1, run a local coordinator. Wait until it prints its listening URL.

```bash
board_cli serve --data "$HOME/agent-kanban-demo"
```

In terminal 2, create the board and queue the case.

```bash
export KANBAN_URL=http://127.0.0.1:8060
board_id=$(board_cli board-save --file "$examples/review.yaml" | board_result_id)
ticket_id=$(board_cli create --board "$board_id" --stage Review \
  --title "Check tenant isolation" --assignment "$examples/case.md" | board_result_id)
board_cli show --board "$board_id" --ticket "$ticket_id"
```

Expect `Ready` at revision 1. You can already open the case in the [board viewer](http://127.0.0.1:8060/boards).

To get a review, run one worker attempt on a Linux host with a configured Codex CLI, Node.js, `tini` and `flock` on its path. This step uses model quota.

```bash
board_cli worker --board "$board_id" --ticket "$ticket_id" --once
board_cli show --board "$board_id" --ticket "$ticket_id"
```

Open the latest report when the ticket reaches **Done**. Check the calls and observed values against the case. If the worker exits without a report, open **Activity** on the ticket to see the launch settings and failure.

## Keep a reference test blind

Prepare the [isolated worker](../../references/agent-kanban.md#run-blind-reviews) first. Keep the example directory out of its runtime image because it contains the answer. Stop the first coordinator. In both terminals, set the same secret as `KANBAN_TOKEN` and point to the new server.

```bash
read -rsp 'Board token: ' KANBAN_TOKEN
export KANBAN_TOKEN
export KANBAN_URL=http://127.0.0.1:8062
```

In terminal 1, start a separate store.

```bash
board_cli serve --listen 127.0.0.1:8062 --data "$HOME/agent-kanban-blind-demo"
```

In terminal 2, queue two reviews. Attach the held-out test to a closed reference ticket. Only **Compare** depends on that ticket.

```bash
board_id=$(board_cli board-save --file "$examples/blind.yaml" | board_result_id)

queue_case_ticket() {
  board_cli create --board "$board_id" --assignment "$examples/case.md" "$@" | board_result_id
}

first_id=$(queue_case_ticket --stage Review --title "First review")
second_id=$(queue_case_ticket --stage Review --title "Second review")
reference_id=$(queue_case_ticket --stage Reference --title "Held-out test" \
  --file "$examples/reference.md")
compare_id=$(queue_case_ticket --stage Compare --title "Compare the evidence" \
  --depends "$first_id" --depends "$second_id" --depends "$reference_id")

board_cli find --board "$board_id"
```

Expect two **Ready** reviews, a **Closed** reference and a **Waiting** comparison. Run two worker slots with the paths to your image and relay.

```bash
board_cli worker --board "$board_id" --slots 2 \
  --isolated-rootfs /path/to/clean-image --inference-socket /path/to/responses.sock
```

Use the [operator view](http://127.0.0.1:8062/boards) to verify the handoff. If the browser asks for credentials, enter the board token as the password.

| Where to look | What you should see |
| --- | --- |
| Each review's Activity → task | The case, with no dependency reports or reference attachment |
| Compare's Activity → task | Two closing reports followed by the reference file, after both reviews submitted |
| Verdict | A separate assessment of each review, with evidence for each return value |

Stop the polling worker with Ctrl+C. The verdict remains on the board. To read it from the terminal, run `board_cli show --board "$board_id" --ticket "$compare_id"`.
