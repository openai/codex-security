import { readFile } from "node:fs/promises";
import { Cli, z } from "incur";
import { resolveConfigPath } from "../config-path.js";
import type { PatchStep } from "./steps.js";

export function patchRunCommands(
  currentDirectory: () => string,
  environment: NodeJS.ProcessEnv,
  signals: (controller: AbortController) => () => void,
) {
  const file = z.string().min(1);
  const options = z.object({
    state: file.describe(
      "Private repair state directory outside the checkout.",
    ),
  });
  const config = { format: "json", mcp: false, options } as const;
  const path = (name: string) => resolveConfigPath(currentDirectory(), name);
  async function execute(state: string, step: PatchStep) {
    const { runPatchStep } = await import("./steps.js");
    const controller = new AbortController();
    const release = signals(controller);
    try {
      return await runPatchStep(
        path(state),
        step,
        controller.signal,
        environment,
      );
    } finally {
      release();
    }
  }
  return Cli.create("run", {
    description: "Coordinate a resumable multi-pass patch across CLI calls.",
  })
    .command("skill", {
      description: "Print the resumable repair instructions.",
      format: "md",
      output: z.string(),
      mcp: false,
      run: () =>
        readFile(
          new URL("../../docs/hosted-patch/SKILL.md", import.meta.url),
          "utf8",
        ),
    })
    .command("init", {
      ...config,
      description:
        "Pin the input and revision in a new private state directory.",
      options: options.extend({
        input: file.describe("Hosted multi-pass JSON input file."),
      }),
      run: ({ options: o }) =>
        execute(o.state, {
          action: "init",
          input: path(o.input),
        }),
    })
    .command("next", {
      ...config,
      description: "Prepare or resume outstanding role requests.",
      run: ({ options: o }) => execute(o.state, { action: "next" }),
    })
    .command("submit", {
      ...config,
      description:
        "Validate a response for a pending role and check the workspace.",
      options: options.extend({
        result: file.describe("JSON result file for a pending request."),
      }),
      run: ({ options: o }) =>
        execute(o.state, { action: "submit", result: path(o.result) }),
    })
    .command("finalize", {
      ...config,
      description:
        "Export the completed decision, evidence and any accepted diff without applying it.",
      run: ({ options: o }) => execute(o.state, { action: "finalize" }),
    });
}
