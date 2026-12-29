import { z } from "incur";
import { ScanSettingsSchema } from "../scan-settings.js";
import { filePath, nonempty, text } from "./schemas.js";

export type ReportPrefix = "validation" | "exploitability";

export function htmlReportFilename(prefix: ReportPrefix, timestamp: string) {
  return `${prefix}_report_${timestamp}.html`;
}
export const DEFAULT_HTML_REPORT =
  /(?:^|\/)(?:validation|exploitability)_report_\d{8}T\d{9}Z\.html$/u;

export function reportFileOption(prefix: ReportPrefix) {
  const filename = htmlReportFilename(prefix, "<timestamp>");
  return filePath
    .optional()
    .describe(
      `Save the full report in the selected --format (default: JSON). The file must not already exist. HTML defaults to ${filename} in the current directory.`,
    );
}

export const analyzerInputOptions = z.object({
  analyzerInput: z
    .array(nonempty)
    .default([])
    .describe(
      "Include runtime evidence with stacks=PATH. Pass a file, directory, or quoted glob.",
    ),
  sources: z
    .array(text)
    .optional()
    .describe(
      "Investigate only these source functions. Repeat for each function, or omit to discover sources.",
    ),
  sinks: z
    .array(text)
    .min(1)
    .optional()
    .describe(
      "Investigate only these sink functions. Repeat for each function, or omit to discover sinks.",
    ),
});

export const investigationOptions = z.object({
  ...analyzerInputOptions.shape,
  cyberAccessProgram: ScanSettingsSchema.shape.cyberAccessProgram.describe(
    "Cyber access program for the investigator and reviewer turns. Local OpenAI validation prefers Daybreak Blue when available. Use --codex daybreak=false for Standard.",
  ),
  progressEvents: filePath
    .optional()
    .describe("Stream investigation progress to a new JSON Lines file."),
  reportFile: reportFileOption("validation"),
});
