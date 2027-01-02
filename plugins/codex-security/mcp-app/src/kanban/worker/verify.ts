import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Proposal, Stage } from "../types.ts";
import { runCodex } from "./codex.ts";
import { boundedText, message, openRegular, pin } from "./files.ts";
import { download } from "./inputs.ts";
import { nextRateDelay, RateLimitError } from "./progress.ts";
import type { Session } from "./session.ts";

const schema = {
  type: "object",
  properties: { accept: { type: "boolean" }, feedback: { type: "string" } },
  required: ["accept", "feedback"],
  additionalProperties: false,
};
export async function readVerdict(
  root: string,
  name: string,
  signal: AbortSignal,
): Promise<{ accept: boolean; feedback: string }> {
  const file = await openRegular(root, name);
  try {
    const v = JSON.parse(await boundedText(file, 64 * 1024, signal));
    if (
      typeof v?.accept !== "boolean" ||
      typeof v.feedback !== "string" ||
      !v.feedback.trim()
    )
      throw new Error("verdict requires boolean accept and nonempty feedback");
    return v;
  } finally {
    await file.close();
  }
}

export async function verify(
  s: Session,
  privateDir: string,
  stage: Stage,
  proposal: Proposal,
) {
  const dir = await mkdtemp(join(privateDir, "verify-"));
  try {
    await writeFile(join(dir, "verdict-schema.json"), JSON.stringify(schema), {
      mode: 0o600,
    });
    const prompt = `# Verify proposed ticket ${proposal.ref}

Apply the new-ticket requirements for stage ${stage.name}.

${stage.verifier}

## Destination work instructions (context)

${stage.prompt ?? ""}

## Proposal

Title: ${proposal.title}

${proposal.assignment}

Dependencies: [${proposal.dependencies?.join(" ") ?? ""}]

Files:
${await download(s, dir, "files", proposal.files)}
Review these frozen inputs. Return a JSON object with boolean accept and nonempty Markdown feedback. If you reject the proposal, explain what change would satisfy the requirements.
`;
    await s.activity("verifier", prompt);
    const workspace = await pin(dir);
    try {
      let wait = 0,
        failure = "";
      for (let i = 0, errors = 0; errors < 2; i++) {
        const name = "verdict-" + i + ".json";
        let verdict;
        try {
          await runCodex(s, dir, prompt, join(dir, name));
          verdict = await readVerdict(workspace.path, name, s.signal);
        } catch (e) {
          s.signal.throwIfAborted();
          if (e instanceof RateLimitError && s.r.opts.backoff) {
            wait = nextRateDelay(s.r.opts.backoff, wait);
            await s.backoff("verifier", wait);
            continue;
          }
          errors++;
          wait = 0;
          failure = message(e);
          await s.activity("verifier", "Checking error: " + failure);
          if (s.r.opts.hold?.test(failure)) break;
          continue;
        }
        await s.activity(
          "verifier",
          "accept=" + verdict.accept + "\n\n" + verdict.feedback,
        );
        return verdict;
      }
      const error = new Error("verifier checking failed: " + failure);
      try {
        await s.call("fail", { kind: "verifier", text: failure });
      } finally {
        if (!s.signal.aborted) s.revoke(error);
      }
      throw error;
    } finally {
      await workspace.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
