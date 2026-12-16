import { expect } from "bun:test";
import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { JsonObject } from "../../src/config.js";
import type { OnCodex } from "../cli-fixtures.js";
import { git } from "../git-fixture.js";

// Exercise the same role contract through App Server and hosted JSON-RPC.
export class PatchScript {
  private solves = 0;
  scores: number[] = [];
  omitOneTree = false;
  confirmExistingFix = true;

  constructor(private readonly file = "value") {}

  async apply(directory: string) {
    await writeFile(join(directory, this.file), "fix " + ++this.solves + "\n");
  }

  async reply(output: NonNullable<Parameters<OnCodex>[1]>) {
    const { directory, prompt, patchSchema, onEvent } = output.appServer!;
    const message = await this.run(
      { directory, prompt, outputSchema: patchSchema! },
      onEvent!,
    );
    output.stdout.write(JSON.stringify(message));
    return 0;
  }

  async run(
    {
      directory,
      prompt,
      outputSchema,
    }: { directory: string; prompt: string; outputSchema: JsonObject },
    onEvent: (event: Record<string, unknown>) => void,
  ) {
    const context = JSON.parse(
      prompt.split("Execution context (data):\n").at(-1)!,
    );
    if (outputSchema["title"] === "SolverReport") {
      await this.apply(directory);
      expect(context.pr_description_path).toBeUndefined();
      return {
        outcome: "patch",
        pr_desc_md: "Change the value.",
        summary: "Changed value",
        checks: [],
        limitations: ["Full suite has not run."],
      };
    }
    if (outputSchema["title"] === "ReviewResult") {
      expect(await readFile(join(directory, this.file), "utf8")).toContain(
        "fix",
      );
      return { assessment_md: "Checked the change." };
    }
    expect(context.finding).toMatch(/\S/);
    expect(context.inputs_directory).toBeUndefined();
    expect(context.scoring_rubric).toMatch(/\S/);
    expect(context.selection_rule).toBe("score >= selection_threshold");
    const ids = Object.keys(context.candidates);
    const commands: string[] =
      context.workspace_verification_command.split("\n");
    for (const command of this.omitOneTree ? commands.slice(1) : commands) {
      // Only generated Git arguments. No shell, even when the fixture path has spaces.
      const [exe, ...argv] = command.split(" ");
      expect(exe).toBe("git");
      onEvent({
        method: "item/completed",
        params: {
          item: {
            type: "commandExecution",
            command,
            cwd: directory,
            exitCode: 0,
            status: "completed",
            aggregatedOutput: git(directory, ...argv),
          },
        },
      });
    }
    const reported = context.already_fixed_reports.length > 0;
    expect(prompt.includes("Set nothing_to_patch")).toBe(reported);
    expect(commands.length).toBe(ids.length + Number(reported));
    const score = ids.length ? (this.scores.shift() ?? 9) : 0;
    const best = ids.at(-1)!;
    return {
      ratings: Object.fromEntries(
        ids.map((id) => [
          id,
          { score: id === best ? score : 5, feedback: "Reviewed the diff." },
        ]),
      ),
      selected_patch_id: score >= 7 ? best : null,
      ...(reported ? { nothing_to_patch: this.confirmExistingFix } : {}),
      justification:
        reported && this.confirmExistingFix
          ? "Verified the existing fix on the base."
          : "Compared every proposal.",
    };
  }
}

export async function prepareIgnoredSymlink(
  repository: string,
  outside: string,
  script: PatchScript,
) {
  const ignore = join(repository, ".gitignore");
  await writeFile(ignore, "generated\n");
  git(repository, "add", ".gitignore");
  git(repository, "commit", "-qm", "Ignore generated files");
  await symlink(outside, join(repository, "generated"), "junction");
  const apply = script.apply.bind(script);
  script.apply = async (directory) => {
    await apply(directory);
    await writeFile(
      join(directory, ".gitignore"),
      "# Include generated files\n",
    );
    await mkdir(join(directory, "generated"));
    await writeFile(join(directory, "generated", "new.txt"), "check\n");
  };
}

export const fixedReport = {
  outcome: "already_fixed",
  pr_desc_md: null,
  summary: "The value is already set to the safe default.",
  checks: [{ command: "git show HEAD:value", result: "base" }],
  limitations: [],
};

export function fixedCommand(directory: string, exitCode = 0) {
  return {
    method: "item/completed",
    params: {
      item: {
        type: "commandExecution",
        command: "git show HEAD:value",
        cwd: directory,
        status: "completed",
        exitCode,
        aggregatedOutput: git(directory, "show", "HEAD:value"),
      },
    },
  };
}
