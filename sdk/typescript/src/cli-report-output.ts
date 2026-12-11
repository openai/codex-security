import { formatSecurityPolicyText as escapeTerminalText } from "./security-policy.js";

const controls = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/u;

export function escapeReportOutput(
  output: string,
  format: string,
  value?: unknown,
): string {
  if (format === "md") return escapeTerminalText(output, true);
  if (format === "toon" && controls.test(output)) {
    // Incur writes a selected string verbatim, including any quotes,
    // delimiters and trailing newlines. Only quote the complete value.
    if (typeof value === "string")
      return '"' + escapeTerminalText(value.replace(/["\\]/gu, "\\$&")) + '"';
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
