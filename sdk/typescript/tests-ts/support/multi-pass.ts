import { expect } from "bun:test";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { JsonObject } from "../../src/config.js";
import type { OnCodex } from "../cli-fixtures.js";
import { git, initGitFixture } from "../git-fixture.js";

export async function addSubmodule(repository: string) {
  const dependency = join(repository, "dependency");
  initGitFixture(dependency, { guard: "safe\n", ".gitignore": "override\n" });
  await writeFile(
    join(repository, ".gitmodules"),
    '[submodule "dependency"]\n\tpath = dependency\n\turl = ./dependency.git\n',
  );
  git(repository, "-c", "advice.addEmbeddedRepo=false", "add", ".");
  git(repository, "commit", "-qm", "Add local dependency");
  return join(dependency, "guard");
}

/**
 * Git that sees one checkout as owned by another account, like a container mount.
 * Hosted runners can trust every directory in the system configuration, so skip it.
 */
export async function otherOwnerGit(directory: string, repository: string) {
  const path = join(directory, "git");
  await writeFile(
    path,
    `#!/bin/sh
export GIT_CONFIG_NOSYSTEM=1
[ "$(pwd -P)" = "${repository}" ] && export GIT_TEST_ASSUME_DIFFERENT_OWNER=1
exec "${Bun.which("git")}" "$@"
`,
    { mode: 0o755 },
  );
  return path;
}

export function patchContext({ prompt }: { prompt: string }) {
  return JSON.parse(prompt.split("Execution context (data):\n").at(-1)!);
}

// Exercise the same role contract through App Server and resumable CLI turns.
export class PatchScript {
  private solves = 0;
  scores: number[] = [];
  feedback = "Reviewed the diff.";
  omitOneTree = false;
  confirmExistingFix = true;

  async apply(directory: string) {
    await writeFile(join(directory, "value"), "fix " + ++this.solves + "\n");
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
    const context = patchContext({ prompt });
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
      expect(await readFile(join(directory, "value"), "utf8")).toContain("fix");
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
          { score: id === best ? score : 5, feedback: this.feedback },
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
