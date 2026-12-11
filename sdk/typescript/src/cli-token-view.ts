import { Formatter } from "incur";
import { estimateTokenCount, sliceByTokens } from "tokenx";
import { escapeReportOutput } from "./cli-report-output.js";
import { asRecord } from "./record.js";

export interface TokenView {
  count?: boolean;
  limit?: number;
  offset?: number;
}

/** Take a window of the formatted data, keeping failure details and pagination
 * metadata outside the window. Full envelopes arrive as JSON in every format.
 */
export function formatOutputView(
  response: string,
  format: Formatter.Format,
  fullOutput: boolean,
  view?: TokenView,
  report = false,
): string {
  const json = format === "json" || format === "jsonl";
  const envelope =
    fullOutput || !json ? asRecord(JSON.parse(response)) : undefined;
  const failed = envelope?.["ok"] === false;
  const serialize = (data: unknown) => {
    const formatted = Formatter.format(data, format);
    const text = report
      ? escapeReportOutput(formatted, format, data)
      : formatted;
    return !text || text.endsWith("\n") ? text : text + "\n";
  };
  let data = envelope?.["data"];
  // Keep the framework's optional notices alongside non-envelope results.
  const cta = asRecord(envelope?.["meta"])?.["cta"];
  if (cta && !fullOutput && !view?.count)
    data = { ...(asRecord(data) ?? { data }), cta };
  const complete = () =>
    json ? response : serialize(fullOutput ? envelope : data);
  if (!view || (failed && data == null && (json || !view.count)))
    return complete();
  const text = (envelope ? serialize(data) : response).replace(/\n$/u, "");
  const total = estimateTokenCount(text);
  if (view.count) {
    if (!failed || !json) return `${total}\n`;
    const { data: _data, ...failure } = envelope;
    return serialize({
      ...failure,
      meta: { ...asRecord(failure["meta"]), tokenCount: total },
    });
  }
  const start = Math.min(view.offset ?? 0, total);
  const end = Math.min(start + (view.limit ?? total), total);
  if (start === 0 && end === total) return complete();
  const page = `${sliceByTokens(text, start, end)}\n[truncated: showing tokens ${start}–${end} of ${total}]`;
  if (!fullOutput || !envelope)
    return (json ? JSON.stringify(page) : page) + "\n";
  return serialize({
    ...envelope,
    data: page,
    meta: {
      ...asRecord(envelope["meta"]),
      ...(start < end && end < total && { nextOffset: end }),
    },
  });
}
