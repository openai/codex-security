import { mkdirSync } from "node:fs";
import { open, rm } from "node:fs/promises";
import { parseArgs, type ParseArgsOptionsConfig } from "node:util";
import { authorClient } from "./author-client.ts";
import {
  type Client,
  validWorkerURL,
  type WorkerCredential,
} from "./client.ts";
import { serveHosted } from "./hosted-server.ts";
import { backupInstance, reopenInstance, restoreInstance } from "./instance.ts";
import { migrateLegacy } from "./migration.ts";
import { acquireServerLock } from "./register.ts";
import { validBoardID } from "./schema.ts";
import { exportBoard, importBoard } from "./transfer.ts";
import type { Request } from "./types.ts";

export interface CliOptions {
  signal?: AbortSignal;
  entrypoint?: string;
}

const commands = new Map<string, string[]>(
  Object.entries({
    "board-export": ["data", "board", "file"],
    "board-import": ["data", "file", "owner"],
    "instance-backup": ["data", "file", "idle-only"],
    "instance-restore": ["data", "file"],
    "instance-reopen": ["data", "members"],
    migrate: ["data"],
    whoami: [],
    members: ["board"],
    "member-set": ["board", "employee", "role"],
    "worker-grants": ["board"],
    "worker-grant": ["board", "out"],
    "worker-revoke": ["board", "grant"],
    serve: [
      "data",
      "employee-socket",
      "worker-url",
      "worker-listen",
      "max-upload-bytes",
      "min-free-bytes",
      "listen",
      "share-listen",
      "share-origin",
    ],
  }),
);
const membership = new Set([
  "whoami",
  "members",
  "member-set",
  "worker-grants",
  "worker-grant",
  "worker-revoke",
]);

function required(v: string, key: string) {
  if (!v) throw new Error("--" + key + " is required");
  return v;
}

export async function issueCredential(
  c: Client,
  board: string,
  path: string,
  signal?: AbortSignal,
) {
  const { worker_url } = await c.call<{ worker_url: string }>(
    "whoami",
    {},
    signal,
  );
  if (!validWorkerURL(worker_url))
    throw new Error("employee service did not advertise a valid worker URL");
  const file = await open(path, "wx", 0o600);
  let grant: string | undefined;
  try {
    const g = await c.call("worker-grant", { board_id: board }, signal);
    grant = g.id;
    if (
      g.board_id !== board ||
      !validBoardID(board) ||
      !g.id ||
      !validBoardID(g.id) ||
      g.secret?.length !== 68 ||
      !/^kb1_[0-9a-f]+$/.test(g.secret) ||
      !Number.isFinite(Date.parse(g.expires_at))
    )
      throw new Error("invalid worker grant received");
    const cred: WorkerCredential = {
      version: 1,
      worker_url,
      board_id: board,
      grant_id: g.id,
      secret: g.secret,
      expires_at: g.expires_at,
    };
    await file.writeFile(JSON.stringify(cred) + "\n");
    await file.sync();
    await file.close();
    console.log(
      "Issued grant %s for board %s (expires %s). Credential saved to %s.",
      grant,
      board,
      g.expires_at,
      path,
    );
  } catch (cause) {
    try {
      if (grant)
        await c.call(
          "worker-revoke",
          { board_id: board, grant_id: grant },
          AbortSignal.timeout(5000),
        );
    } catch {
      throw new Error(
        "Could not save credential. Inspect grants and revoke grant " + grant,
        { cause },
      );
    } finally {
      try {
        await file.close();
      } finally {
        await rm(path, { force: true });
      }
    }
    throw cause;
  }
}

export async function runAdminCli(
  cmd: string,
  args: string[],
  opts: CliOptions = {},
) {
  const keys = commands.get(cmd);
  if (!keys) return false;
  const flags = args.map((a) => a.replace(/^-(?=[a-zA-Z])/, "--"));
  if (
    cmd === "serve" &&
    !flags.some((a) =>
      /^--(?:employee-socket|worker-listen|worker-url)(?:=|$)/.test(a),
    )
  )
    return false;
  if (flags.includes("--help") || flags.includes("--h")) {
    console.log(
      "kanban",
      cmd,
      keys.map((k) => "--" + k + (k === "idle-only" ? "" : " VALUE")).join(" "),
    );
    return true;
  }
  const options: ParseArgsOptionsConfig = Object.fromEntries(
    keys.map((k) => [k, { type: k === "idle-only" ? "boolean" : "string" }]),
  );
  const { values } = parseArgs({ args: flags, options, strict: true });
  const str = (k: string, def = "") =>
    typeof values[k] === "string" ? String(values[k]) : def;
  const need = (k: string) => required(str(k), k);
  const signal = opts.signal,
    entry = opts.entrypoint ?? process.argv[1];
  if (membership.has(cmd)) {
    const q: Request = {};
    if (cmd !== "whoami") q.board_id = need("board");
    if (cmd === "worker-revoke") q.grant_id = need("grant");
    if (cmd === "member-set") {
      q.employee_id = need("employee");
      q.role = need("role");
      if (!["reader", "editor", "remove"].includes(q.role))
        throw new Error("--role must be reader, editor, or remove");
      if (q.role === "remove") q.role = "";
    }
    const client = await authorClient(signal);
    if (cmd === "worker-grant")
      await issueCredential(client, q.board_id!, need("out"), signal);
    else console.log(JSON.stringify(await client.call(cmd, q, signal)));
    return true;
  }
  const dir = cmd.startsWith("instance-")
    ? need("data")
    : str("data", "data/kanban");
  if (cmd === "serve") {
    if (
      str("listen", "127.0.0.1:8060") !== "127.0.0.1:8060" ||
      str("share-listen") ||
      str("share-origin")
    )
      throw new Error("cannot use standalone listeners in hosted mode");
    await serveHosted(
      {
        dataDir: dir,
        workerURL: str("worker-url"),
        maxUploadBytes: Number(str("max-upload-bytes", String(512 << 20))),
        minFreeBytes: Number(str("min-free-bytes", String(256 << 20))),
        entrypoint: entry,
      },
      need("employee-socket"),
      str("worker-listen", "127.0.0.1:8061"),
      signal,
    );
  } else if (cmd === "board-export") {
    await exportBoard(dir, need("board"), need("file"), entry, signal);
  } else {
    if (cmd === "board-import" || cmd === "instance-restore")
      mkdirSync(dir, { recursive: true, mode: 0o700 });
    const lock = acquireServerLock(dir);
    try {
      switch (cmd) {
        case "board-import":
          console.log(
            await importBoard(dir, need("file"), str("owner"), signal),
          );
          break;
        case "instance-backup":
          await backupInstance(
            dir,
            need("file"),
            !!values["idle-only"],
            signal,
          );
          break;
        case "instance-restore":
          await restoreInstance(dir, need("file"), signal);
          break;
        case "instance-reopen":
          reopenInstance(dir, need("members"));
          break;
        case "migrate":
          migrateLegacy(dir);
          break;
      }
    } finally {
      lock.close();
    }
  }
  return true;
}
