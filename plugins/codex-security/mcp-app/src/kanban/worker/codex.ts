import { basename, dirname, join } from "node:path";
import { guestWork, launch } from "./isolation.ts";
import { ProcessClock, SilenceError } from "./progress.ts";
import type { Runtime, Session } from "./session.ts";

export function codexArgs(r: Runtime, verdict?: string) {
  const sandbox = r.isolation
    ? "danger-full-access"
    : verdict
      ? "read-only"
      : "workspace-write";
  const argv = [
    "exec",
    "--json",
    "--ephemeral",
    "--skip-git-repo-check",
    "--sandbox",
    sandbox,
  ];
  const model = verdict ? r.opts.verifierModel : r.opts.model;
  if (model) argv.push("--model", model);
  if (verdict) {
    const out = r.isolation ? join(guestWork, basename(verdict)) : verdict;
    argv.push(
      "--output-schema",
      join(dirname(out), "verdict-schema.json"),
      "--output-last-message",
      out,
    );
  }
  return [...argv, "-"];
}

export async function runCodex(
  s: Session,
  dir: string,
  task: string,
  verdict?: string,
) {
  s.signal.throwIfAborted();
  const role = verdict ? "verifier" : "generator",
    clock = (s[role] = new ProcessClock()),
    { r } = s;
  const watchdog = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  function check() {
    if (s.signal.aborted) return;
    const paused = !verdict && s.waiting > 0 && !s.committed;
    const left = paused ? r.opts.stall : r.opts.stall - clock.idle;
    if (left > 0) {
      timer = setTimeout(check, Math.min(left, 2 ** 31 - 1));
      return;
    }
    const error = new SilenceError(
      `Codex silent for ${r.opts.stall}ms; last event: ${clock.event}`,
    );
    watchdog.abort(error);
    if (!verdict) s.cancel(error);
  }
  if (r.opts.stall) check();
  try {
    await launch(
      r.supervisor,
      r.isolation,
      [r.opts.codex, ...codexArgs(r, verdict)],
      {
        dir,
        task,
        verdict,
        signal: AbortSignal.any([s.signal, watchdog.signal]),
        observe(label) {
          if (!s.committed) clock.mark(label);
        },
      },
    );
  } catch (e) {
    if (!(s.committed && watchdog.signal.aborted)) throw e;
  } finally {
    clearTimeout(timer);
    s[role] = undefined;
  }
}
