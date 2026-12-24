import { createRequire } from "node:module";
import { Filter, Formatter } from "incur";
import * as tokenx from "tokenx";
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
 * metadata outside the window. Accept structured results before serialization.
 */
export function formatOutputView(
  response: string | Record<string, unknown>,
  format: Formatter.Format | undefined,
  fullOutput: boolean,
  view?: TokenView,
  report = false,
): string {
  const json = format === "json" || format === "jsonl";
  const envelope =
    typeof response !== "string"
      ? response
      : fullOutput || !json
        ? asRecord(JSON.parse(response))
        : undefined;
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
    json && typeof response === "string"
      ? response
      : serialize(fullOutput ? envelope : data);
  const nativeWindow = !json && !report;
  if (
    !view ||
    (!nativeWindow && failed && data == null && (json || !view.count))
  )
    return complete();
  // Native scan windows use Incur's tokenizer (which can differ from the
  // SDK's) and include the formatter's trailing newline in the token count.
  const tokens: Pick<typeof tokenx, "estimateTokenCount" | "sliceByTokens"> =
    nativeWindow
      ? (createRequire(import.meta.resolve("incur"))("tokenx") as typeof tokenx)
      : tokenx;
  // Before dispatch, Incur pages argument errors themselves. Once a scan
  // returns data, even an empty selection must leave the error untouched.
  const pageError = nativeWindow && failed && !Object.hasOwn(envelope, "data");
  const text = nativeWindow
    ? Formatter.format(pageError ? envelope["error"] : data, format)
    : (envelope ? serialize(data) : complete()).replace(/\n$/u, "");
  const total = tokens.estimateTokenCount(text);
  if (view.count) {
    if (!failed || !json) return `${total}\n`;
    const { data: _data, ...failure } = envelope;
    return serialize({
      ...failure,
      meta: { ...asRecord(failure["meta"]), tokenCount: total },
    });
  }
  const offset = view.offset ?? 0;
  const stop = view.limit === undefined ? total : offset + view.limit;
  const start = Math.min(offset, total);
  const end = Math.min(stop, total);
  if ((nativeWindow ? offset : start) === 0 && end === total) return complete();
  // Incur includes trailing whitespace when the requested end exceeds total.
  const excerpt = nativeWindow
    ? tokens.sliceByTokens(text, offset, stop)
    : tokens.sliceByTokens(text, start, end);
  const page = `${excerpt}\n[truncated: showing tokens ${start}–${end} of ${total}]`;
  if (!fullOutput || !envelope)
    return (json ? JSON.stringify(page) : page) + "\n";
  return serialize({
    ...envelope,
    [pageError ? "error" : "data"]: page,
    meta: {
      ...asRecord(envelope["meta"]),
      ...(start < end && end < total && { nextOffset: end }),
    },
  });
}
