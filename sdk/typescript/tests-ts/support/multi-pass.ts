import { expect } from "bun:test";
import { cp, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { OnCodex } from "../cli-fixtures.js";
import { git } from "../git-fixture.js";
import { gitText } from "./shell.js";

// Stub the single skill handoff. Use real Git trees and diffs for CLI verification.
export class PatchScript {
  private solves = 0;
  scores: number[] = [];
  result: Record<string, unknown> = {};

  constructor(private readonly file = "value") {}

  async apply(directory: string) {
    await writeFile(join(directory, this.file), "fix " + ++this.solves + "\n");
  }

  async reply(output: NonNullable<Parameters<OnCodex>[1]>) {
    const { directory, prompt, patchSchema } = output.appServer!;
    expect(patchSchema?.["type"]).toBe("object");
    expect(prompt).toContain("$codex-security:patch-multipass");
    const cwd = join(directory, "candidate");
    await cp(join(directory, "repo"), cwd, {
      recursive: true,
      verbatimSymlinks: true,
    });
    const base = git(cwd, "rev-parse", "HEAD");
    expect(prompt).toContain(base);
    await this.apply(cwd);
    git(cwd, "add", "--all");
    const tree = git(cwd, "write-tree");
    const score = this.scores.shift() ?? 9;
    if (score >= 7)
      await writeFile(
        join(directory, "winner.patch"),
        gitText(["diff", "--binary", base, tree], { cwd }),
      );
    output.stdout.write(
      JSON.stringify({
        status: score >= 7 ? "accepted" : "failed",
        rounds: 1,
        accepted_round: score >= 7 ? 1 : null,
        reviewed_tree: score >= 7 ? tree : null,
        score,
        feedback: "Reviewed the diff.",
        justification: "Compared all proposals.",
        pr_desc_md: "Change the value.",
        summary: score >= 7 ? "Changed value" : "Rejected proposal",
        checks: [],
        limitations: ["Full suite has not run."],
        ...this.result,
      }),
    );
    return 0;
  }
}
