import { Formatter } from "incur";
import { escapeReportOutput } from "./cli-token-view.js";
import type { readSavedScanLogs } from "./scan-logs.js";

// Format records separately: a saved log document can exceed the runtime's
// maximum string length even though each session and event fits comfortably.
export function* scanLogsJson(
  logs: Awaited<ReturnType<typeof readSavedScanLogs>>,
  cta?: unknown,
): Generator<Uint8Array> {
  const chunk = (json: string) => Buffer.from(escapeReportOutput(json, "json"));
  yield chunk(
    `{\n  "scanId": ${JSON.stringify(logs.scanId)},\n  "threadId": ${JSON.stringify(logs.threadId)}`,
  );
  for (const key of ["sessions", "events"] as const) {
    yield chunk(`,\n  "${key}": [`);
    let first = true;
    for (const record of logs[key]) {
      const formatted = Formatter.format(record, "json").replaceAll(
        "\n",
        "\n    ",
      );
      yield chunk(`${first ? "\n" : ",\n"}    ${formatted}`);
      first = false;
    }
    yield chunk(first ? "]" : "\n  ]");
  }
  if (cta !== undefined) {
    const formatted = Formatter.format(cta, "json").replaceAll("\n", "\n  ");
    yield chunk(`,\n  "cta": ${formatted}`);
  }
  yield chunk("\n}\n");
}
