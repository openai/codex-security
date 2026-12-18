import {
  readdir,
  readFile,
  rename,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join, relative, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { z } from "zod";
import { newId } from "../types.ts";
import { boundedText, message, openRegular, pin, within } from "./files.ts";
import { parseFlags } from "./options.ts";

export const agentHelp = `stage NAME | find [TEXT] | show ID | prepared | discard @ref
prepare --ref @name --stage NAME --title TEXT --assignment FILE [--file PATH] [--depends ID]
finish --stage NAME --report FILE [--file PATH] [--depends ID] [--link SOURCE,KIND,TARGET]
Repeat --file, --depends and --link as needed. "." as a link source means the current ticket.`;

// The local mailbox uses capitalized envelopes. Proposal and Link are wire objects.
// Null slices can be sent by an agent from an older workspace.
const str = z.string(),
  empty = str.default("");
const strings = str
  .array()
  .nullish()
  .transform((list) => list ?? []);
const link = z.object({ source: str, kind: str, target: str });
const command = z.object({
  Op: z.enum([
    "stage",
    "show",
    "find",
    "prepared",
    "discard",
    "prepare",
    "finish",
  ]),
  Arg: empty,
  Report: empty,
  Paths: strings,
  Proposal: z
    .object({
      stage: empty,
      title: empty,
      assignment: empty,
      ref: str.optional(),
      dependencies: strings,
    })
    .prefault({}),
  Links: link
    .array()
    .nullish()
    .transform((list) => list ?? []),
});
export type AgentCommand = z.output<typeof command>;

export async function parseAgent(args: string[], work: string) {
  const [Op, ...rest] = args;
  const q = command.safeParse({ Op });
  if (!q.success) throw new Error(agentHelp);
  const result = q.data;
  if (["stage", "show", "discard"].includes(Op)) {
    if (rest.length !== 1) throw new Error(Op + " takes one name or ID");
    result.Arg = rest[0];
  } else if (Op === "find") result.Arg = rest.join(" ");
  else if (Op === "prepared") {
    if (rest.length) throw new Error("prepared takes no arguments");
  } else {
    const prepare = Op === "prepare";
    const { get, all } = parseFlags(rest, [
      "stage",
      "file",
      "depends",
      ...(prepare ? ["ref", "title", "assignment"] : ["link", "report"]),
    ]);
    const file = get(prepare ? "assignment" : "report");
    if (!file || !get("stage")) throw new Error(agentHelp);
    const text = await readFile(file, "utf8");
    const p = result.Proposal;
    p.stage = get("stage");
    p.dependencies = all("depends");
    if (prepare) {
      p.ref = get("ref");
      p.title = get("title");
      p.assignment = text;
    } else result.Report = text;
    result.Paths = all("file").map((file) => {
      if (!within(work, resolve(file)))
        throw new Error("attachment must be inside " + work);
      return relative(work, resolve(file)) || ".";
    });
    result.Links = all("link").map((s) => {
      const parts = s.split(",");
      if (parts.length !== 3)
        throw new Error(
          "expected source,kind,target in --link " + JSON.stringify(s),
        );
      return { source: parts[0], kind: parts[1], target: parts[2] };
    });
  }
  return result;
}

async function writeMessage(path: string, payload: unknown) {
  await writeFile(path + ".tmp", JSON.stringify(payload), {
    flag: "wx",
    mode: 0o600,
  });
  await rename(path + ".tmp", path);
}

export async function agent(args: string[], signal?: AbortSignal) {
  if (!args.length || ["--help", "-h"].includes(args[0])) {
    console.log(agentHelp);
    return;
  }
  let work = process.cwd();
  while (
    !(await stat(join(work, ".kanban")).then(
      (s) => s.isDirectory(),
      () => false,
    ))
  ) {
    if (dirname(work) === work)
      throw new Error("run this command inside an active ticket workspace");
    work = dirname(work);
  }
  const q = await parseAgent(args, work),
    mail = await pin(join(work, ".kanban")),
    id = newId();
  try {
    await writeMessage(join(mail.path, id + ".request"), q);
    for (;;) {
      signal?.throwIfAborted();
      const name = id + ".reply";
      const file = await openRegular(mail.path, name).catch((e) => {
        if (e.code !== "ENOENT") throw e;
      });
      if (!file) {
        await sleep(60, undefined, { signal });
        continue;
      }
      try {
        const result = JSON.parse(
          await file.readFile({ encoding: "utf8", signal }),
        );
        await unlink(join(mail.path, name)).catch(() => {});
        if (result.Error) throw new Error(result.Error);
        console.log(result.Text ?? "");
        return;
      } finally {
        await file.close();
      }
    }
  } finally {
    await mail.close();
  }
}

export async function serveMailbox(
  mail: string,
  dispatch: (q: AgentCommand) => Promise<string>,
  signal: AbortSignal,
) {
  const handlers = new Set<Promise<void>>();
  try {
    while (!signal.aborted) {
      for (const entry of await readdir(mail, { withFileTypes: true })) {
        if (signal.aborted) break;
        if (!entry.isFile() || !/^.{32}\.request$/s.test(entry.name)) continue;
        const file = await openRegular(mail, entry.name).catch(() => undefined);
        if (!file) continue;
        try {
          await unlink(join(mail, entry.name));
        } catch {
          await file.close();
          continue;
        }
        const handle = async () => {
          const reply = await (async () => {
            let q: AgentCommand;
            try {
              q = command.parse(
                JSON.parse(await boundedText(file, 32 << 20, signal)),
              );
            } finally {
              await file.close();
            }
            return { Text: await dispatch(q) };
          })().catch((error) => ({ Error: message(error) }));
          await writeMessage(
            join(mail, entry.name.slice(0, 32) + ".reply"),
            reply,
          );
        };
        const done = handle()
          .catch(() => {})
          .finally(() => handlers.delete(done));
        handlers.add(done);
      }
      await sleep(40, undefined, { signal });
    }
  } catch (error) {
    if (!signal.aborted) throw error;
  } finally {
    await Promise.all(handlers);
  }
}
