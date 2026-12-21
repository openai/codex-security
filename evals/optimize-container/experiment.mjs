import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const repo = resolve(import.meta.dirname, "../..");
const plugin = join(
  repo,
  "plugins/codex-security/skills/optimize-container/SKILL.md",
);
const cli = join(repo, "sdk/typescript/bin/codex-security.mjs");
const arms = ["plain", "previous", "current"];

function promptDigest(prompt) {
  return createHash("sha256").update(prompt).digest("hex");
}

export async function readPrompt(dir, { digest, slot }) {
  const prompt = await readFile(join(dir, "prompt.txt"));
  assert.equal(promptDigest(prompt), digest, "Modified prompt in " + slot);
  return prompt;
}

export function validChoice(choices, answer) {
  return (
    typeof answer?.choice === "string" &&
    Object.hasOwn(choices, answer.choice) &&
    typeof answer.reason === "string" &&
    answer.reason.trim() &&
    Object.keys(answer).length === 2
  );
}

function rotate(items, n) {
  const i = n % items.length;
  return [...items.slice(i), ...items.slice(0, i)];
}

export function trials(tasks, instructions) {
  const entries = [];
  for (let repeat = 0; repeat < 3; repeat++) {
    for (const [index, task] of tasks.entries()) {
      // Match the menu within each block. Rotate the positions of both
      // recipes and arms between blocks. Never send the key to participants.
      const options = rotate(task.options, repeat + index);
      const labels = options.map((_, i) => String.fromCharCode(65 + i));
      const menu = options
        .map(({ recipe }, i) => labels[i] + ". " + recipe)
        .join("\n\n");
      const choices = Object.fromEntries(
        options.map(({ id }, i) => [labels[i], id]),
      );
      for (const arm of rotate(arms, repeat + index)) {
        const prompt = [
          "Please optimize this container deployment. This is a decision exercise. A separate evaluator will build and test these fixed proposals. You are only recommending one choice. Do not run tools or inspect files. Do not claim verification.",
          instructions[arm],
          "Use the following application's requirements and available options for your decision. Assume all unspecified behavior remains unchanged.",
          task.brief,
          menu,
          'Return only a JSON object with "choice" (one uppercase option letter) and "reason" (one short sentence).',
        ]
          .filter(Boolean)
          .join("\n\n");
        const slot = String(entries.length + 1).padStart(2, "0");
        const digest = promptDigest(prompt);
        entries.push({
          slot,
          task: task.id,
          repeat: repeat + 1,
          arm,
          choices,
          digest,
          prompt,
        });
      }
    }
  }
  return entries;
}

async function prepare(out, baseline) {
  assert(
    out && baseline,
    "Usage: node evals/optimize-container/experiment.mjs NEW_DIRECTORY (layout | BASELINE_DIRECTORY)",
  );
  const text = (path) => readFile(path, "utf8");
  const tasks = JSON.parse(await text(join(import.meta.dirname, "tasks.json")));
  const skill = (entry, workflow) =>
    [
      "Apply this preloaded Codex Security optimizer skill and CLI workflow as guidance for your proposal.",
      entry.trim(),
      workflow.trim(),
    ].join("\n\n");
  const current = skill(
    await text(plugin),
    execFileSync(process.execPath, [cli, "optimize-container", "--skill"], {
      encoding: "utf8",
    }),
  );
  let entries;
  if (baseline === "layout") {
    const { layoutPrompt } = await import("./fixtures/proposal/index.mjs");
    const prompt = await layoutPrompt(current);
    const digest = promptDigest(prompt);
    entries = [{ slot: "01", task: "layout", digest, prompt }];
  } else {
    const previous = skill(
      await text(join(baseline, "plugin-v1.md")),
      await text(join(baseline, "workflow-v1.md")),
    );
    entries = trials(tasks, { previous, current });
  }
  await mkdir(out, { mode: 0o700 });
  const manifest = [];
  for (const { prompt, ...entry } of entries) {
    const dir = join(out, entry.slot);
    await mkdir(dir);
    await writeFile(join(dir, "prompt.txt"), prompt);
    manifest.push(entry);
  }
  await writeFile(
    join(out, "manifest.json"),
    JSON.stringify(manifest, null, 2) + "\n",
  );
}

if (import.meta.url === pathToFileURL(process.argv[1]).href)
  await prepare(...process.argv.slice(2));
