import { RE2JS } from "re2js";
import { hostname } from "node:os";
import { resolve } from "node:path";
import { readWorkerCredential } from "../client.ts";
import { maxRateDelay } from "./progress.ts";

export function parseFlags(
  args: string[],
  names: string[],
  booleans: string[] = [],
) {
  const options = new Map<string, string[]>();
  for (let i = 0; i < args.length; ++i) {
    if (args[i] === "--" && i === args.length - 1) break;
    const m = /^--?([^=]+)(?:=(.*))?$/s.exec(args[i]);
    if (!m || !names.includes(m[1]))
      throw new Error("unexpected argument " + args[i]);
    const [, name, explicit] = m;
    const value = explicit ?? (booleans.includes(name) ? "true" : args[++i]);
    if (value === undefined) throw new Error("--" + name + " requires a value");
    const values = options.get(name) ?? [];
    values.push(value);
    options.set(name, values);
  }
  return {
    get: (key: string, fallback = "") => options.get(key)?.at(-1) ?? fallback,
    has: (key: string) => options.has(key),
    all: (key: string) => options.get(key) ?? [],
  };
}

const units: Record<string, number> = {
  ns: 1e-6,
  us: 0.001,
  µs: 0.001,
  μs: 0.001,
  ms: 1,
  s: 1000,
  m: 60_000,
  h: 3_600_000,
};
export function duration(s: string) {
  let rest = s.replace(/^[+-]/, ""),
    value = 0;
  if (rest === "0") return 0;
  if (!rest) throw new Error("invalid duration " + s);
  while (rest) {
    const m = /^(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)/.exec(rest);
    if (!m) throw new Error("invalid duration " + s);
    value += Number(m[1]) * units[m[2]];
    rest = rest.slice(m[0].length);
  }
  if (!Number.isFinite(value)) throw new Error("invalid duration " + s);
  return s.startsWith("-") ? -value : value;
}

const flags = {
  board: "Board ID. Optional when supplied by a worker credential.",
  url: "Server URL. Defaults to KANBAN_URL or http://127.0.0.1:8060.",
  "credential-file":
    "Private hosted worker credential. Supplies the server, board and token.",
  name: "Worker name shown on the board. Defaults to hostname-pid.",
  workdir: "Private worker directory. Defaults to kanban-work.",
  codex:
    "Codex executable, resolved inside the guest when isolated. Defaults to codex.",
  model: "Model for ticket agents. Defaults to the configured Codex model.",
  "verifier-model":
    "Model for proposal verifiers. Defaults to the ticket model.",
  slots:
    "Concurrent ticket agents, each with up to one verifier. Defaults to 1.",
  once: "Have each slot attempt one claim, then exit.",
  poll: "Idle poll interval. Defaults to 1s.",
  ticket: "Claim only this ticket ID.",
  "resume-revision":
    "Operator only. Resume a held ticket at this revision. Requires --ticket, --once and one slot.",
  "isolated-rootfs": "Clean Linux runtime image. Requires --inference-socket.",
  "inference-socket":
    "Dedicated, stateless Responses API relay socket. Requires --isolated-rootfs.",
  "hold-on-error":
    "Hold a failed ticket for review when its diagnostic matches this RE2 expression.",
  "stall-timeout":
    "Stop a silent Codex process after this interval. The default 0 reports activity without stopping it.",
  "rate-limit-backoff":
    "Initial retry delay after a rate limit. Doubles up to 15m. The default 0 disables retries.",
};
export const workerHelp = [
  "Run one Codex session per claimed ticket. Linux, procfs, tini and flock are required.",
  "worker (--board ID | --credential-file FILE) [options]",
  "",
  ...Object.entries(flags).map(
    ([name, help]) => "  --" + name.padEnd(21) + help,
  ),
  "",
  "Use KANBAN_TOKEN for servers that require authentication. Durations accept values such as 250ms, 30s and 5m.",
].join("\n");

export function workerOptions(args: string[], env = process.env) {
  const { get, has } = parseFlags(args, Object.keys(flags), ["once"]);
  const int = (name: string, fallback: number) => {
    if (!has(name)) return fallback;
    const s = get(name),
      n = Number(s);
    if (!/^[+]?\d+$/.test(s) || !Number.isSafeInteger(n) || n < 1)
      throw new Error("--" + name + " must be a positive integer");
    return n;
  };
  const bool = get("once", "false");
  if (!/^(1|0|[tfTF]|true|True|TRUE|false|False|FALSE)$/.test(bool))
    throw new Error("expected boolean for --once");
  const once = /^(1|t|true)$/i.test(bool),
    slots = int("slots", 1),
    resume = int("resume-revision", 0),
    ticket = get("ticket");
  let board = get("board"),
    url = get("url", env.KANBAN_URL || "http://127.0.0.1:8060"),
    token = env.KANBAN_TOKEN;
  if (get("credential-file")) {
    const c = readWorkerCredential(get("credential-file"));
    if (
      (has("board") && board !== c.board_id) ||
      (has("url") &&
        url.replace(/\/+$/, "") !== c.worker_url.replace(/\/+$/, ""))
    )
      throw new Error("--board and --url must match the worker credential");
    if (resume) throw new Error("resuming a held ticket requires an operator");
    board = c.board_id;
    url = c.worker_url;
    token = c.secret;
  }
  if (!board) throw new Error("worker requires --board");
  if (has("ticket") && !ticket.trim())
    throw new Error("ticket ID must not be empty");
  if (resume && !(ticket && once && slots === 1))
    throw new Error("--resume-revision requires --ticket, --once and one slot");
  const address = new URL(url);
  if (!address.host || !["http:", "https:"].includes(address.protocol))
    throw new Error("invalid worker server URL " + url);
  const stall = duration(get("stall-timeout", "0")),
    poll = duration(get("poll", "1s")),
    backoff = duration(get("rate-limit-backoff", "0"));
  if (stall < 0) throw new Error("--stall-timeout must not be negative");
  if (poll <= 0) throw new Error("--poll must be positive");
  if (backoff < 0 || backoff > maxRateDelay)
    throw new Error("--rate-limit-backoff must be between 0 and 15m");
  const pattern = get("hold-on-error");
  if (has("hold-on-error") && !pattern)
    throw new Error("error pattern must not be empty");
  return {
    board,
    url,
    token,
    slots,
    once,
    ticket,
    resume,
    poll,
    stall,
    backoff,
    hold: pattern ? RE2JS.compile(pattern) : undefined,
    dir: resolve(get("workdir", "kanban-work")),
    name: get("name", hostname() + "-" + process.pid),
    codex: get("codex", "codex"),
    model: get("model"),
    verifierModel: get("verifier-model") || get("model"),
    rootfs: get("isolated-rootfs"),
    socket: get("inference-socket"),
  };
}
export type WorkerOptions = ReturnType<typeof workerOptions>;
