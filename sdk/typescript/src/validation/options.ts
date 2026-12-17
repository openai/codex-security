import { z } from "incur";
import { ScanSettingsSchema } from "../scan-settings.js";
import { filePath, nonempty, text } from "./schemas.js";

export const reportFileOption = filePath
  .optional()
  .describe(
    "Save the full report in the selected --format (default: JSON). The file must not already exist. HTML defaults to validation_report_<timestamp>.html in the current directory.",
  );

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
    "Cyber access program for the investigator and reviewer turns.",
  ),
  progressEvents: filePath
    .optional()
    .describe("Stream investigation progress to a new JSON Lines file."),
  reportFile: reportFileOption,
});
