import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Client } from "../client.ts";
import { KanbanError, newId, type Claim, type EmptyClaim } from "../types.ts";
import { serveMailbox } from "./agent.ts";
import { codexArgs, runCodex } from "./codex.ts";
import { commands } from "./commands.ts";
import { message, pin } from "./files.ts";
import { task } from "./inputs.ts";
import { guestBundle, insideInference, isolation } from "./isolation.ts";
import { workerHelp, workerOptions } from "./options.ts";
import { nextRateDelay, RateLimitError, SilenceError } from "./progress.ts";
import { delay, retry, Session, type Runtime } from "./session.ts";
import { executable, guardian, lockDirectory, managed } from "./supervisor.ts";

export { agent, agentHelp } from "./agent.ts";
export { workerHelp } from "./options.ts";

const quote = (s: string) => "'" + s.replaceAll("'", "'\\''") + "'";

async function execute(s: Session) {
  const { r } = s,
    dir = await mkdtemp(join(r.opts.dir, "attempt-")),
    work = join(dir, "work");
  try {
    const mailbox = join(work, ".kanban");
    for (const path of [mailbox, join(work, "output")])
      await mkdir(path, { recursive: true, mode: 0o700 });
    const argv = r.isolation
      ? ["node", guestBundle]
      : [process.execPath, r.supervisor.entrypoint];
    await writeFile(
      join(work, "kanban"),
      "#!/bin/sh\nexec " + argv.map(quote).join(" ") + ' "$@"\n',
      { mode: 0o700 },
    );
    const prompt = await task(s, work);
    await s.activity(
      "settings",
      JSON.stringify({
        executable: r.opts.codex,
        isolated: !!r.isolation,
        args: codexArgs(r),
        verifier_args: codexArgs(r, "<verifier-dir>/verdict.json"),
        product_instructions:
          "Codex supplies its own product instructions and configured settings separately from the task.",
      }),
    );
    await s.activity("task", prompt);
    const root = await pin(work);
    try {
      const mail = await pin(mailbox);
      try {
        const served = serveMailbox(
          mail.path,
          commands(s, dir, root.path),
          s.signal,
        ).catch((e) => s.cancel(e));
        try {
          await runCodex(s, work, prompt);
        } finally {
          s.cancel();
          await served;
        }
      } finally {
        await mail.close();
      }
    } finally {
      await root.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function notify(s: Session, parent: AbortSignal, error: unknown) {
  const text = error === undefined ? "Codex process exited" : message(error);
  const signal = AbortSignal.any([parent, AbortSignal.timeout(5000)]);
  const send = (op: string, kind: string, text: string) =>
    s.r.client
      .call(op, s.request({ kind, text }), signal)
      .catch((e) =>
        console.error(
          "record %s for ticket %s: %s",
          kind,
          s.claim.ticket.id,
          message(e),
        ),
      );
  if (!s.abandoned) {
    const hold =
      error !== undefined &&
      !(error instanceof SilenceError) &&
      s.r.opts.hold?.test(text);
    await send(
      "fail",
      hold ? "review" : "execution",
      "agent exited before Finish: " + text,
    );
  }
  await send("activity", "exit", text);
}

async function runTicket(
  r: Runtime,
  claim: Claim,
  parent: AbortSignal,
  notifications: Set<Promise<void>>,
) {
  let wait = 0;
  for (;;) {
    const s = new Session(r, claim, parent),
      renewal = s.renew();
    let error: unknown;
    try {
      if (wait) await s.backoff("generator", wait);
      await execute(s);
    } catch (e) {
      error = e;
    } finally {
      s.cancel();
      await renewal;
    }
    if (parent.aborted) return;
    if (!s.abandoned && r.opts.backoff && error instanceof RateLimitError) {
      wait = nextRateDelay(r.opts.backoff, wait);
      continue;
    }
    if (error !== undefined)
      console.error("ticket %s: %s", claim.ticket.id, message(error));
    const sent = notify(s, parent, error).finally(() =>
      notifications.delete(sent),
    );
    notifications.add(sent);
    return;
  }
}

function hasClaim(claim?: Claim | EmptyClaim): claim is Claim {
  return !!claim?.id;
}

async function slot(
  r: Runtime,
  signal: AbortSignal,
  notifications: Set<Promise<void>>,
) {
  const { opts } = r;
  while (!signal.aborted) {
    const request = {
      board_id: opts.board,
      ticket_id: opts.ticket,
      expected: opts.resume,
      worker: opts.name,
      isolated: !!r.isolation,
      request_id: newId(),
    };
    let claim: Claim | EmptyClaim | undefined;
    try {
      claim = await retry(r, signal, () =>
        r.client.call("claim", request, signal),
      );
    } catch (e) {
      if (opts.resume || !(e instanceof KanbanError && e.status === 409))
        throw e;
    }
    if (hasClaim(claim)) {
      if (claim.isolated && !r.isolation)
        throw new Error(
          "server returned an isolated claim to a worker without isolation",
        );
      await runTicket(r, claim, signal, notifications);
    } else if (opts.resume)
      throw new Error("specified ticket could not be resumed and claimed");
    if (opts.once) return;
    if (!claim?.id) await delay(opts.poll, signal);
  }
}

export async function worker(
  args: string[],
  options: { signal?: AbortSignal; entrypoint?: string } = {},
) {
  if (args[0] === "_run") return guardian(args.slice(1), options.signal);
  if (args[0] === "_inference")
    return insideInference(args.slice(1), options.signal);
  if (args.length === 1 && ["--help", "-h", "-help"].includes(args[0])) {
    console.log(workerHelp);
    return;
  }
  const opts = workerOptions(args),
    client = new Client(opts.url, opts.token);
  if (process.platform !== "linux")
    throw new Error("worker process supervision requires Linux");
  const controller = new AbortController(),
    signal = options.signal
      ? AbortSignal.any([controller.signal, options.signal])
      : controller.signal;
  await mkdir(opts.dir, { recursive: true, mode: 0o700 });
  opts.dir = await realpath(opts.dir);
  const lock = await lockDirectory(opts.dir);
  try {
    const supervisor = {
      lock: lock.fd,
      tini: await executable("tini"),
      entrypoint: await realpath(options.entrypoint ?? process.argv[1]),
    };
    const iso = await isolation(opts, supervisor, signal);
    if (!iso) {
      opts.codex = await executable(opts.codex);
      // Exercise the installed supervisor and CLI before asking for a claim.
      await managed(supervisor, ["/bin/true"], {
        dir: opts.dir,
        task: "",
        signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      });
    }
    const r = { opts, client, supervisor, isolation: iso },
      notifications = new Set<Promise<void>>();
    await Promise.all(
      Array.from({ length: opts.slots }, () =>
        slot(r, signal, notifications).catch((e) => {
          if (!signal.aborted) controller.abort(e);
        }),
      ),
    );
    await Promise.all(notifications);
    controller.signal.throwIfAborted();
  } finally {
    await lock.close();
  }
}
