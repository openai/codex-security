import { Filter } from "incur";
import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";

const controls = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/u;

export function escapeReportOutput(
  output: string,
  { format, data }: { format: string; data: unknown },
  selector?: string,
): string {
  if (format === "md") return escapeTerminalText(output, true);
  if (format === "toon" && controls.test(output)) {
    // Incur writes a selected string verbatim, including any quotes,
    // delimiters and trailing newlines. Only quote the complete value.
    if (selector) {
      const value = Filter.apply(data, Filter.parse(selector));
      if (
        typeof value === "string" &&
        (output === value || output === value + "\n")
      )
        return (
          '"' + escapeTerminalText(value.replace(/["\\]/gu, "\\$&")) + '"\n'
        );
    }
    // Bare token windows can start or end inside a quoted string. Incur
    // appends a separate notice line to these plain-text excerpts.
    if (output.includes("\n[truncated:"))
      return escapeTerminalText(output, true);
    // TOON only decodes escapes in quoted strings. Skip strings that
    // are already quoted and keep indentation and list markers outside.
    output = output.replace(/"(?:[^"\\]|\\.)*"|[^":,\n]+/gu, (token) => {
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
