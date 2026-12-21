import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { readDefinition, encodeCliMutation } from "./cli-request.ts";
import { authorClient } from "./author-client.ts";
import { defaultURL } from "./client.ts";
import { newId, type Proposal, type Request } from "./types.ts";

const commands: Record<string, { flags: string; description: string }> = {
  serve: {
    flags: "listen data share-listen share-origin",
    description: "Serve the API and browser board.",
  },
  "share-link": {
    flags: "board origin",
    description: "Print a read-only link to ordinary columns on one board.",
  },
  boards: { flags: "limit offset", description: "List accessible boards." },
  board: { flags: "board", description: "Read a board definition." },
  "board-save": {
    flags: "file board expected name request-id",
    description: "Create or update from YAML, or rename with --name.",
  },
  "board-create": {
    flags: "template name request-id",
    description: "Start an empty board from a saved template.",
  },
  "board-delete": {
    flags: "board expected name request-id",
    description:
      "Permanently delete a board and its history. Confirm with its exact name and revision.",
  },
  templates: { flags: "", description: "List saved template names." },
  template: { flags: "template", description: "Read a template." },
  "template-save": {
    flags: "name file board expected request-id",
    description: "Copy a definition from a file or existing board.",
  },
  create: {
    flags: "board stage title assignment file depends request-id",
    description: "Create a ticket.",
  },
  edit: {
    flags:
      "board ticket expected stage title assignment file depends request-id",
    description:
      "Edit from the expected revision. Attachments are appended. Dependencies, if supplied, replace the existing list.",
  },
  find: {
    flags: "board stage search limit offset",
    description: "Search ticket titles and assignments.",
  },
  show: {
    flags: "board ticket revision limit offset",
    description: "Read a ticket, its evidence and relationships.",
  },
  stop: {
    flags: "board ticket claim request-id",
    description: "Revoke the specified claim and hold the ticket.",
  },
  resume: {
    flags: "board ticket expected request-id",
    description: "Release a held ticket at the expected revision.",
  },
  changes: {
    flags: "board from to cursor upper limit",
    description: "Page through a stable range of changes.",
  },
  upload: {
    flags: "file",
    description: "Upload a file and print its name and SHA-256.",
  },
  download: {
    flags: "digest file",
    description: "Verify and save an attachment.",
  },
  rpc: {
    flags: "",
    description:
      "Send JSON on stdin to a named operation, preserving exact request bytes. Usage: kanban rpc OP < request.json",
  },
};
const flags: Record<string, string> = {
  listen: "HOST:PORT (default 127.0.0.1:8060)",
  data: "Storage directory (default data/kanban)",
  "share-listen": "HOST:PORT on a separate read-only listener",
  "share-origin": "External HTTPS origin of that listener",
  origin: "Dedicated HTTPS origin of the share listener",
  board: "Board ID",
  ticket: "Ticket ID",
  expected: "Current revision required for this change",
  name: "Board or template name",
  template: "Saved template name",
  stage: "Stage name",
  title: "Ticket title",
  assignment: "Markdown file. Use - for stdin.",
  depends: "Dependency ticket ID (repeatable). Use --depends='' to clear.",
  limit: "Page size",
  offset: "Page offset",
  search: "Search text",
  revision: "Saved ticket revision",
  claim: "Claim ID",
  from: "Inclusive RFC3339 timestamp",
  to: "Exclusive RFC3339 timestamp",
  cursor: "Start after this cursor",
  upper: "Snapshot upper cursor",
  digest: "SHA-256",
  "request-id": "Stable ID for retrying this request (default a new random ID)",
};
const admin = [
  "whoami",
  "members",
  "member-set",
  "worker-grant",
  "worker-grants",
  "worker-revoke",
  "board-export",
  "board-import",
  "instance-backup",
  "instance-restore",
  "instance-reopen",
  "migrate",
];
export const usage = `Agent Kanban · Markdown tickets for Codex workers

Usage: kanban COMMAND [options]

${Object.entries(commands)
  .map(([cmd, d]) => "  " + cmd.padEnd(16) + d.description)
  .join("\n")}
  worker          Run Codex on ready tickets.
  mcp             Serve operator tools over stdio.
  agent           Commands available inside a claimed ticket.

Hosted access
  whoami | members | member-set | worker-grant | worker-grants | worker-revoke
Storage
  board-export | board-import | instance-backup | instance-restore | instance-reopen | migrate

Run kanban COMMAND --help for options.
Set KANBAN_URL (default ${defaultURL}) and KANBAN_TOKEN to connect.`;
export interface CliOptions {
  signal?: AbortSignal;
  entrypoint?: string;
}
const isHelp = (x: string) => ["--help", "-help", "-h"].includes(x);
function help(op: string) {
  const file =
    op === "create" || op === "edit"
      ? "File to attach (repeatable)"
      : op === "download"
        ? "Destination path"
        : op === "upload"
          ? "Path to upload"
          : "Board definition YAML";
  const names = commands[op].flags.split(" ").filter(Boolean);
  const lines = [
    op + " · " + commands[op].description,
    ...names.map(
      (n) => "  --" + n.padEnd(16) + (n === "file" ? file : flags[n]),
    ),
  ];
  if (op === "serve")
    lines.push(
      "Set KANBAN_TOKEN for clients and a distinct KANBAN_VIEWER_TOKEN for the read-only browser.",
      "Share links use KANBAN_SHARE_KEY, a separate 32-byte hex key.",
      "For hosted mode, use --employee-socket PATH and --worker-url URL.",
    );
  return lines.join("\n");
}
// Like the original standalone CLI, flags accept --name=value, --name value, and -name value.
function options(op: string, args: string[]) {
  const allowed = new Set(commands[op].flags.split(" "));
  const values = new Map<string, string[]>();
  for (let i = 0; i < args.length; i++) {
    if (isHelp(args[i])) return;
    if (args[i] === "--" && i === args.length - 1) break;
    const m = /^--?([a-z-]+)(?:=(.*))?$/s.exec(args[i]);
    if (!m || !allowed.has(m[1]))
      throw new Error("Unexpected argument " + args[i] + " for " + op);
    const [, key, inline] = m,
      value = inline ?? args[++i];
    if (value === undefined) throw new Error("Supply a value for --" + key);
    if (!values.has(key)) values.set(key, []);
    values.get(key)!.push(value);
  }
  return values;
}
const print = (value: unknown) => console.log(JSON.stringify(value, null, 2));
async function stdin() {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks);
}

export async function runCli(
  args: string[],
  opts: CliOptions = {},
): Promise<void> {
  const [op, ...rest] = args;
  if (op === "help" && rest.length) return runCli([...rest, "--help"], opts);
  if (!op || op === "help" || isHelp(op)) {
    console.log(usage);
    return;
  }
  if (op === "mcp" && rest.length === 1 && isHelp(rest[0])) {
    console.log("Usage: kanban mcp");
    return;
  }
  const signal = opts.signal;
  if (op === "worker")
    return (await import("./worker/index.ts")).worker(rest, opts);
  if (op === "agent")
    return (await import("./worker/index.ts")).agent(rest, signal);
  const hosted =
    op === "serve" &&
    rest.some((a) =>
      /^--?(employee-socket|worker-url|worker-listen|max-upload-bytes|min-free-bytes)(=|$)/.test(
        a,
      ),
    );
  if (
    (hosted || admin.includes(op) || !Object.hasOwn(commands, op)) &&
    (await (await import("./admin-cli.ts")).runAdminCli(op, rest, opts))
  )
    return;
  if (!Object.hasOwn(commands, op))
    throw new Error("Unknown command " + op + ". See kanban --help.");
  if (op === "rpc") {
    if (rest.length === 1 && isHelp(rest[0])) {
      console.log(help(op));
      return;
    }
    if (rest.length !== 1) throw new Error(help(op));
    print(
      await (await authorClient(signal)).call(rest[0], await stdin(), signal),
    );
    return;
  }
  const values = options(op, rest);
  if (!values) {
    console.log(help(op));
    return;
  }
  const get = (k: string) => values.get(k)?.at(-1);
  const required = (k: string) => {
    const v = get(k);
    if (!v) throw new Error("--" + k + " is required");
    return v;
  };
  const integer = (k: string) => {
    const v = get(k);
    if (v === undefined) return;
    if (!/^[+-]?\d+$/.test(v) || !Number.isSafeInteger(Number(v)))
      throw new Error("Expected an integer for --" + k);
    return Number(v);
  };

  if (op === "share-link") {
    const { Shares } = await import("./share.ts");
    console.log(new Shares(required("origin")).link(required("board")));
    return;
  }
  if (op === "serve") {
    const { startStandalone } = await import("./standalone.ts");
    const server = await startStandalone({
      listen: get("listen"),
      data: get("data"),
      shareListen: get("share-listen"),
      shareOrigin: get("share-origin"),
      signal,
    });
    try {
      console.error("Kanban listening on " + server.url);
      if (server.shareURL)
        console.error("Read-only board links listening on " + server.shareURL);
      if (!signal) await new Promise(() => {});
      else if (!signal.aborted) await once(signal, "abort");
    } finally {
      await server.close();
    }
    return;
  }

  const client = await authorClient(signal);
  if (op === "upload") {
    console.log(JSON.stringify(await client.put(required("file"), signal)));
    return;
  }
  if (op === "download")
    return client.get(
      { digest: required("digest"), name: "file" },
      required("file"),
      signal,
    );

  const q: Request = {
    board_id: get("board"),
    ticket_id: get("ticket"),
    expected: integer("expected"),
  };
  for (const key of ["stage", "search", "template", "name"] as const)
    if (values.has(key)) q[key] = get(key);
  for (const key of ["revision", "limit", "offset", "cursor", "upper"] as const)
    if (values.has(key)) q[key] = integer(key);
  for (const k of ["from", "to"] as const) {
    const v = get(k);
    if (!v) continue;
    if (
      !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/.test(v) ||
      !Number.isFinite(Date.parse(v))
    )
      throw new Error("Expected RFC3339 for --" + k);
    q[k] = v;
  }
  if (commands[op].flags.includes("request-id"))
    q.request_id = get("request-id") ?? newId();
  if (
    !["board-save", "template-save"].includes(op) &&
    commands[op].flags.split(" ").includes("board")
  )
    required("board");
  if (op === "stop") q.claim_id = required("claim");
  const file = get("file");
  if (op === "template-save") {
    q.template = required("name");
    delete q.name;
    if (!!file === !!q.board_id)
      throw new Error("Specify exactly one of --file or --board");
  }
  if (op === "board-delete" && (!q.name || (q.expected ?? 0) < 1))
    throw new Error(
      "Deletion requires --expected REV and --name EXACT_BOARD_NAME",
    );
  if (op === "board-save") {
    if (!!file === !!q.name)
      throw new Error("Specify exactly one of --file or --name");
    if (q.name && (!q.board_id || (q.expected ?? 0) < 1))
      throw new Error("Renaming requires --board ID and --expected REV");
  }
  if ((op === "board-save" || op === "template-save") && file)
    q.board = readDefinition(
      await readFile(file, { signal, encoding: "utf8" }),
    );
  if (op === "create" || op === "edit") {
    let proposal: Proposal = { stage: "", title: "", assignment: "" };
    if (op === "edit") {
      const {
        ticket: { ref, title, stage, assignment, dependencies, files },
      } = await client.call(
        "show",
        {
          board_id: q.board_id,
          ticket_id: required("ticket"),
          revision: q.expected,
          detail_part: "ticket",
        },
        signal,
      );
      proposal = { ref, title, stage, assignment, dependencies, files };
    }
    proposal.title = get("title") ?? proposal.title;
    proposal.stage = q.stage ?? proposal.stage;
    const deps = values.get("depends");
    if (deps) proposal.dependencies = deps.filter(Boolean);
    const path = get("assignment");
    if (path)
      proposal.assignment =
        path === "-"
          ? (await stdin()).toString()
          : await readFile(path, { encoding: "utf8", signal });
    for (const path of values.get("file") ?? [])
      (proposal.files ??= []).push(await client.put(path, signal));
    q.ticket = proposal;
  }
  print(
    await client.call(
      op,
      q.request_id !== undefined ? encodeCliMutation(q) : q,
      signal,
    ),
  );
}
