# Coordinate security reviews with Agent Kanban

Use a board when a review spans several Codex sessions, or when two reviewers should reach a verdict independently. Each ticket retains its assignment, reports, files and history if a worker disappears.

**[Try it with one ticket](../examples/agent-kanban/README.md).** Can a caller who has permission to read a note receive another tenant's text? The example lets you check a Codex report against a six-line function, then [compare two reviews against a held-out test](../examples/agent-kanban/README.md#keep-a-reference-test-blind).

To follow several agents through an audit, try the [photo pickup example](../examples/intent-audit/README.md). Can a customer use the order number on a queue display to retrieve someone else’s pickup code?

**“No ready tickets” doesn’t establish scan coverage.** A file might be unassigned, or its ticket might be waiting for a dependency. To enumerate a commit, create the tickets automatically and see exactly which paths are still missing reviews, use [Thorough mode](../skills/security-scan/references/thorough-mode.md).

## Start locally

Nothing starts until you run the coordinator. Use Node.js 22.x (22.13.0 or later), 24.x or 26.x. Either [build from source](../examples/agent-kanban/README.md#select-the-cli) or run the bundled CLI from an installed plugin.

```bash
KANBAN_CLI=/absolute/path/to/codex-security/mcp/kanban.cjs
board_cli() { node "$KANBAN_CLI" "$@"; }
board_cli serve --data "$HOME/agent-kanban"
```

Open [Boards](http://127.0.0.1:8060/boards). Without a token, anyone who can connect to that loopback port has operator access. On a shared machine, set a secret `KANBAN_TOKEN` on both server and clients. Enter it as the password if the browser asks for credentials.

Run one coordinator per data directory on a local filesystem that supports hard links. For remote workers, use a tunnel or HTTPS proxy and set `KANBAN_URL` on each client.

## Design a workflow

| To… | On the board |
| --- | --- |
| Assign a review | Give the stage a prompt and the ticket a Markdown assignment. Attach the pinned source with `create --file PATH`. Your local checkout isn't implicitly included. |
| Wait for evidence | Create the follow-up with `--depends ID` for each prerequisite. It becomes ready after all of them close. |
| Record a contradiction | Add a descriptive link between tickets. Links have no effect on scheduling or access. |
| Split work during a review | Have the agent prepare children and refer to them by local names such as `@caller` in Finish. The report, children, links and dependencies commit together. |
| Repeat a workflow locally | Run `template-save --name NAME --board ID`, then `board-create --template NAME --name NEW_NAME`. Each board starts with an independent definition and empty history. |

A stage's optional `verifier` checks **proposed child assignments**. Human-created tickets skip that check. To judge **a completed report**, create a downstream review ticket.

## Use the TypeScript library

To see which reports survived a restart, reopen the directory and read the current ticket revisions. This example needs a board ID from the [one-ticket walkthrough](../examples/agent-kanban/README.md).

```ts
import { openLocalBoard } from "@openai/codex-security/kanban";

const board = openLocalBoard({ dataDir });
try {
  let cursor = 0, upper = 0;
  do {
    const page = await board.call("ticket-page", { board_id, cursor, upper });
    for (const ticket of page.tickets) {
      console.log(ticket.id, ticket.title, ticket.stage, ticket.revision);
    }
    cursor = page.next;
    upper = page.upper;
  } while (cursor < upper);
} finally {
  board.close();
}
```

Opening a directory grants full operator access. You can watch it through a token-protected local coordinator while your program runs. Use `connectBoard({ url, token })` for hosted stores or narrower credentials.

When seeding a large board, send `create-batch` with an array of tickets and one stable request ID per batch. A rejected ticket rolls back its entire batch. The `upper` cursor above bounds ticket creation. Reports can still change during paging. Before declaring coverage, check the `changes` cursor before and after enumeration.

### Give a Codex worker a stage

Call `runCodexTicket` with a connection, board and stage IDs, worker name, source directory, executor, `prepare` callback and abort signal. It returns a finish receipt if it publishes a report and `undefined` when the stage has nothing ready.

In `prepare`, choose the prompt and JSON schema from the leased assignment. Return an `accept` function that checks the result against the source before choosing a destination stage or creating follow-ups. Codex Security's native executor launches a fresh read-only Codex turn with the parent's model settings and read restrictions. Cancellation returns the ticket for reassignment.

The native adapter accepts ordinary reviews. Use the Linux command worker below for boards with private stages or for proposals requiring a scripted verifier.

## Run command workers

A worker needs Linux with `/proc`, Node.js, a configured Codex CLI, a shell, `flock` and `tini`. Give each worker its own work directory. Each slot runs a fresh Codex process and may launch a separate verifier.

```bash
board_cli worker --board "$board_id" --slots 2 --workdir "$HOME/kanban-worker"
```

| If you see… | Next step |
| --- | --- |
| **Waiting** | Open **Relationships** and follow the open prerequisite. |
| **Claimed** with no visible progress | Check **Worker activity** for the last event and lease renewal. Use `--stall-timeout` if you want silence to trigger a retry. |
| **Needs attention** or **Stopped** | Check the notice at the top of the ticket. For a recognized cyber refusal, even read-only viewers can see the provider’s message and the recommendation to use a cyber model. Operators can check **Activity** for details. Once you’ve addressed the cause, run `resume --board ID --ticket ID --expected REV`. |
| A worker host went away | Start a replacement. After the 90-second lease expires, eligible tickets can resume from the last publication. Unpublished drafts are lost. |
| A write lost its reply | Repeat it with the original `--request-id` and unchanged inputs. For `rpc`, preserve the exact request bytes. |

## Run blind reviews

Define confidential stages **before** seeding. Agents can read their own claimed ticket and ordinary tickets. Operators can inspect every ticket. Keep answers out of shared prompts, stage names and any source archives or Git history available to reviewers.

In the [blind comparison](../examples/agent-kanban/blind.yaml), the operator wires Compare to two reviews and a held-out test. What Compare receives depends on how each private ticket closed.

| How the ticket closed | What Compare receives |
| --- | --- |
| Agent finished in a final stage | Closing report and that Finish's attachments |
| Operator created it in a final stage | Its attachments |
| Operator moved it to a final stage | Nothing |

An agent can similarly authorize a handoff when creating producers and wiring a recipient in the same Finish. A known ticket ID gives no such permission. Assignments, earlier reports and logs stay private. Compare becomes private before delivery and its children inherit that protection. To release a verdict, create a separate ordinary ticket with material you have reviewed.

### Prepare an isolated worker

Every job on a board that has ever had a confidential stage requires isolation. Supply these two paths when starting the worker.

| Flag | What you provide |
| --- | --- |
| `--isolated-rootfs` | A clean, immutable image with Node.js, Codex, a shell and their runtime dependencies. Include directories at `/proc`, `/dev`, `/home`, `/tmp`, `/run` and `/work`. Leave credentials and unrelated source out. |
| `--inference-socket` | A dedicated relay serving stateless `POST /v1/responses` with streaming. Keep provider credentials outside the guest. The relay must enforce allowed models and tools and prevent access to other sessions and files. |

Use a dedicated Linux x86-64 or arm64 host or account with Bubblewrap and unprivileged user namespaces. Keep unconfined agents off that account. The launcher probes the sandbox before requesting work. Each guest gets a private workspace and no route to the server or Internet. Codex uses `danger-full-access` inside this outer sandbox.

The harness, relay and administrators are trusted. Guests share a kernel and may have side channels. Use separate VMs if the review requires separate kernels.

Without Bubblewrap, workers use Codex's `workspace-write` sandbox for generators and `read-only` for verifiers. Agents may still be able to read credentials available to the host account. Use isolation for untrusted repository code.

## Share access

**Read-only viewers.** A distinct `KANBAN_VIEWER_TOKEN` grants access to ordinary tickets across the instance. To share just one board, configure `serve` with both `--share-listen` and `--share-origin`. Use a dedicated HTTPS origin and a 32-byte hex `KANBAN_SHARE_KEY`. Run `share-link --board ID --origin ORIGIN` with the same key. Anyone with the link can read that board's ordinary tickets.

**Hosted teams.** On Linux, you can run behind your own authenticating gateway. Leave standalone tokens unset. Use a service-owned socket directory with mode 0700.

```bash
board_cli serve --data /srv/kanban/data \
  --employee-socket /srv/kanban/private/employees.sock \
  --worker-listen 127.0.0.1:8061 --worker-url https://boards.example.org/worker
```

Your gateway supplies TLS and login. Strip inbound `X-Kanban-Employee` headers and set one verified identity before forwarding to the private socket. Proxy the worker URL to the separate worker listener.

Owners grant readers or editors access through **Share board**. Editors can see confidential work. Hosted file downloads check ticket visibility or authorized delivery. Knowing a digest alone grants no access.

For unattended workers, issue a 30-day board credential with `worker-grant --board ID --out worker.json`. Transfer the file privately and use `worker --credential-file worker.json`. Owners can use `worker-grants` and `worker-revoke` to inspect or revoke access.

For Azure CLI login, set `KANBAN_URL` and `KANBAN_EMPLOYEE_ORIGIN` to the same employee HTTPS origin and set `KANBAN_EMPLOYEE_SCOPE`. Configure your gateway to validate the token and strip the `/api/devbox` prefix.

## Author boards through MCP

To ask Codex questions such as “Which reviews are waiting for evidence?”, configure this optional stdio server in the **author's** environment.

```toml
[mcp_servers.agent_kanban]
command = "node"
args = ["/absolute/path/to/codex-security/mcp/kanban.cjs", "mcp"]
env_vars = ["KANBAN_URL", "KANBAN_TOKEN"]
```

The tools act with your permissions, including creating, editing and stopping work. Keep this connection out of worker configurations. A claimed worker uses its local `./kanban agent` mailbox.

## Transfer, back up or upgrade

### Open a board created by the Go coordinator

1. Stop the coordinator. Take an instance backup and keep the old installation available for rollback.
2. Start `node kanban.cjs serve` with the same data directory, listener and access controls. There is no conversion step for an existing sharded store.
3. Open an old report, download an attachment, and check a reader's access to a private ticket before reconnecting workers.

Existing IDs, retry receipts and leases are preserved. Current hosted downloads check authorization even for saved attachment URLs. Review access before rolling back to a server with older download rules.

### Choose what to move

**Move one board.** Run `board-export` on the source and `board-import` on a stopped destination. A hosted destination also needs `--owner EMPLOYEE_ID`. You can export while the source is running. The archive includes private history and its attachments. Memberships and grants stay at the source.

```bash
board_cli board-export --data SOURCE_DIR --board ID --file review.kanban
board_cli board-import --data DEST_DIR --file review.kanban
```

**Recover an instance.** Stop the coordinator before running `instance-backup --data DIR --file backup.zip`. Restore with `instance-restore --data FRESH_DIR --file backup.zip`. This releases claims, revokes grants and blocks serving. Copy and review the generated `recovery-members.json`, then run `instance-reopen --data FRESH_DIR --members REVIEWED_FILE`.

**Migrate a legacy single-file store.** Stop workers and server. Back up the entire data directory, including attachments and SQLite sidecars. Run `migrate --data DIR`. After restart, verify a historical report and download its attachment. Keep the old database as a snapshot.

Import archives only from trusted operators. Deleting a board permanently removes its tickets and history. Shared templates and blobs are retained. There is no automatic garbage collection.

For online exports of busy boards, use Node 22.16 or later. Earlier supported versions use a SQLite snapshot operation that can block writers until the copy finishes.
