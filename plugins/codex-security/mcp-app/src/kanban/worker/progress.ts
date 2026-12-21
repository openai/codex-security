import { performance } from "node:perf_hooks";

export class ProcessClock {
  last = performance.now();
  event = "process started";
  mark(event: string) {
    this.last = performance.now();
    this.event = event;
  }
  get idle() {
    return Math.floor(performance.now() - this.last);
  }
}

// Drain even malformed or oversized JSONL through the next newline. Only
// fixed labels leave this parser via observe. Keep failure details separate.
export class CodexEvents {
  private parts: Buffer[] = [];
  private size = 0;
  private observe: (label: string) => void;
  private diagnose: (message: string) => void;
  constructor(
    observe: (label: string) => void,
    diagnose: (message: string) => void,
  ) {
    this.observe = observe;
    this.diagnose = diagnose;
  }
  write(data: Buffer) {
    while (data.length) {
      const end = data.indexOf(10);
      const part = end < 0 ? data : data.subarray(0, end);
      this.size += part.length;
      if (this.size <= 256 * 1024) this.parts.push(part);
      if (end < 0) return;
      if (this.size <= 256 * 1024)
        this.consume(Buffer.concat(this.parts).toString());
      this.parts = [];
      this.size = 0;
      data = data.subarray(end + 1);
    }
  }
  private consume(line: string) {
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      return;
    }
    const type = event?.type,
      item = event?.item;
    if (type === "thread.started") this.observe("session started");
    if (type === "turn.started") this.observe("turn started");
    if (type === "turn.completed") this.observe("turn completed");
    const itemEvent = [
      "item.started",
      "item.updated",
      "item.completed",
    ].includes(type);
    const message =
      type === "error"
        ? event.message
        : type === "turn.failed"
          ? event.error?.message
          : itemEvent && item?.type === "error"
            ? item.message
            : undefined;
    if (typeof message === "string" && message) this.diagnose(message + "\n");
    if (!itemEvent) return;
    if (item?.type === "agent_message") this.observe("message");
    if (["reasoning", "todo_list"].includes(item?.type))
      this.observe("reasoning");
    if (
      type !== "item.updated" &&
      [
        "command_execution",
        "file_change",
        "mcp_tool_call",
        "collab_tool_call",
        "web_search",
      ].includes(item?.type)
    ) {
      this.observe(
        (item.type === "command_execution" ? "command " : "tool ") +
          (type === "item.started" ? "started" : "completed"),
      );
    }
  }
}

export class SilenceError extends Error {}
export class RateLimitError extends Error {}
export const maxRateDelay = 15 * 60_000;
export const nextRateDelay = (initial: number, previous: number) =>
  previous ? Math.min(2 * previous, maxRateDelay) : initial;
const rateMessage =
  /\b(?:rate[ _-]limit(?:ed|[ _-]exceeded|[ _-]reached)?|too many requests|usage[ _-]limit(?:[ _-]reached)?|insufficient_quota|quota (?:exceeded|exhausted)|(?:status(?: code)?|http(?:\/\d(?:\.\d)?)?|error)[: =]+429)\b/i;
export function terminalRateLimit(diagnostic: string) {
  const lines = diagnostic
    .trimEnd()
    .split("\n")
    .map((s) => s.trim());
  for (let i = lines.length - 1; i >= 0; --i) {
    if (!lines[i] || lines[i] === "exit status 1") continue;
    if (i > 0 && lines[i - 1] === "tokens used") {
      --i;
      continue;
    }
    return rateMessage.test(lines[i]);
  }
  return false;
}
