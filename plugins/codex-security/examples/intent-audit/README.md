# Who can collect the photos?

A customer sees another person's order number on the lab's queue display. Can they use it to get the pickup code? This example follows that question through the desk terminal and self-service kiosk. The [pickup policy](fixture/SECURITY.md) and all three functions fit on one screen.

## Try it without a model

From an installed plugin directory, choose a writable board directory and run the bundled example. It needs Node.js 22.22.2+, 24.15+ or 26.x.

```sh
node mcp/intent-audit.cjs --data "$HOME/lab-board"
```

The replay substitutes scripted replies for model calls. It uses the same claims, dependencies, evidence checks and durable store as a live run. For order 72, Ari gets `null` at the desk. With the same session and order number, the kiosk returns Bea's pickup code.

To watch a review from the first ticket, add `--seed-only` to the initial command. In a second terminal, generate a password and start the viewer.

```sh
export KANBAN_TOKEN="$(node -p 'crypto.randomUUID()')"
echo "$KANBAN_TOKEN"
node mcp/kanban.cjs serve --data "$HOME/lab-board"
```

On PowerShell, use `$env:KANBAN_TOKEN = node -p 'crypto.randomUUID()'` and `$env:KANBAN_TOKEN` for the first two lines. Open the URL the viewer prints. Sign in with username `operator` and the generated password. Keep the viewer open while you resume the audit in the first terminal.

Replace `BOARD_ID` with the printed ID. The first command runs remaining tickets. The second reads current results without starting work.

```sh
node mcp/intent-audit.cjs --data "$HOME/lab-board" --board BOARD_ID
node mcp/intent-audit.cjs --data "$HOME/lab-board" --board BOARD_ID --inspect --json
```

## Run with Codex

In a Codex session with the plugin enabled, ask Codex to **run the photo pickup example with live workers**. The plugin tool `run_codex_security_example_audit({})` uses the session's configured model and credentials. A fresh run normally needs four model turns. It analyzes only the bundled synthetic source. No repository argument is needed.

To get an ID before the first model call, start with `{"seedOnly":true}`. The tool returns the board ID and local store directory. Use that directory in the viewer and inspection commands above. To resume, call the same tool with `{"boardId":"BOARD_ID"}`. Scripted and live runs use separate boards.

## Follow a decision

Open **What can another customer redeem?** and follow a decision back to its caller ticket. Each report retains the exact worker input in `assignment.txt`. Under **Worker activity** you can inspect the Codex thread, turn and token usage when recorded. Each report's `evidence.json` names its input ticket revisions and the exact quoted lines. The first ticket retains copies of all four source files.

```text
pickupLabel assumes the caller checked ownership.
  ├─ desk    Try a signed-in customer requesting someone else's order.
  └─ kiosk   Try the same request and trace the returned value.
Both traces published → a fresh reviewer checks the cases against the policy.
```

Before publishing the assumption and queuing its follow-ups, the host checks that the plan covers both call sites. It records whether the assumption was inferred or documented and the reviewer's confidence. The two caller reviewers work concurrently. Validation waits for both published results. Every caller keeps its own disposition, including rejected and unresolved cases.

The coverage count has a fixed denominator. Each module contains one function, and the source fingerprint covers every file, including the policy. A failed turn contributes nothing to coverage. An unresolved decision leaves the audit incomplete even when all functions have reviews. Quotes and hashes establish which source a verdict refers to. The reviewer still has to reason correctly about that source. Neither the replay nor a live run measures vulnerability recall across other repositories.
