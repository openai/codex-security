import { Filter, Formatter } from "incur";
import { estimateTokenCount, sliceByTokens } from "tokenx";
import { asRecord } from "./record.js";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";

const controls = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/u;

/** Keep Incur's token counts and windows, escaping only the displayed page. */
export function escapeFindingOutput(
  output: string,
  format: string,
  result: unknown,
  filter?: string,
): string {
  if (format === "toon" && filter && controls.test(output)) {
    // Incur prints a selected string verbatim. Quote the original value once
    // so literal backslashes and punctuation survive the round trip.
    const value = Filter.apply(result, Filter.parse(filter));
    if (typeof value === "string") {
      if (output === value || output === value + "\n")
        return escapeReportOutput(output, format, value) + "\n";
      // A truncated string includes a separate pagination notice.
      return escapeTerminalText(output, true);
    }
  }
  return escapeReportOutput(output, format);
}

export function escapeReportOutput(
  output: string,
  format: string | undefined,
  value?: unknown,
): string {
  if (format === "md") return escapeTerminalText(output, true);
  if (format === "toon" || format === undefined) {
    // Incur writes a selected string verbatim. Keep the default Markdown
    // unless terminal controls require escaping or TOON was requested.
    if (typeof value === "string") {
      if (format === undefined && !controls.test(value)) return value;
      return '"' + escapeTerminalText(value.replace(/["\\]/gu, "\\$&")) + '"';
    }
    if (!controls.test(output)) return output;
    // TOON only decodes escapes in quoted strings. Skip strings that
    // are already quoted and keep indentation and list markers outside.
    // A page can end inside a quote. Consume the unfinished string once.
    output = output.replace(/"(?:[^"\\]|\\.)*"?|[^":,\n]+/gu, (token) => {
      if (token.startsWith('"') || !controls.test(token)) return token;
      return token.replace(/^( *(?:- )?)(.*)$/su, '$1"$2"');
    });
    return output.replace(new RegExp(controls, "gu"), (character) =>
      escapeTerminalText(character),
    );
  }
  // JSON and YAML already quote and escape C0 controls.
  return output.replace(/[\u007f-\u009f]/gu, (character) =>
    escapeTerminalText(character),
  );
}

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
  format: Formatter.Format | undefined,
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
