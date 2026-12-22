// Explicit test-only fixtures. Production never synthesizes rules from a symbol.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
export function nativeRules(
  name: string,
  language = "python",
  sourceSymbol?: string,
): Record<string, unknown>[] {
  const calls: object[] = [
    { pattern: `${name}(...)` },
    { pattern: `$RECEIVER.${name}(...)` },
  ];
  if (language === "python") calls.push({ pattern: `image_lib.${name}(...)` });
  if (language === "typescript") {
    calls.push({
      patterns: [
        {
          "pattern-inside": `import {${name} as $ALIAS} from "image_lib";\n...`,
        },
        { pattern: "$ALIAS(...)" },
      ],
    });
  }
  const match = { "pattern-either": calls };
  const caller =
    language === "python"
      ? "def $CALLER(...):\n  ..."
      : language === "go"
        ? "func $CALLER(...) { ... }"
        : "function $CALLER(...) { ... }";
  const base = {
    languages: [language],
    severity: "INFO",
    message: "Candidate call",
  };
  const withCaller = { patterns: [match, { "pattern-inside": caller }] };
  const topLevel = { patterns: [match, { "pattern-not-inside": caller }] };
  if (sourceSymbol) {
    return [
      {
        ...base,
        id: "flow",
        mode: "taint",
        message: "Candidate same-file flow",
        "pattern-sources": [{ pattern: `${sourceSymbol}(...)`, exact: true }],
        // Disjoint sinks keep the enclosing caller when it is known, without
        // emitting a caller finding for every untainted call in the file.
        "pattern-sinks": [withCaller, topLevel],
      },
    ];
  }
  return [
    { ...base, id: "fixture-caller", ...withCaller },
    { ...base, id: "fixture-top-level", ...topLevel },
  ];
}

export async function available(command: string) {
  return promisify(execFile)(command, ["--version"]).then(
    () => true,
    () => false,
  );
}
