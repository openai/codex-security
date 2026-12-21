import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { layoutDockerfile } from "./fixtures/proposal/index.mjs";

const [out, model] = process.argv.slice(2);
assert(out, "Usage: node evals/optimize-container/model.mjs OUT [MODEL]");
const manifest = JSON.parse(readFileSync(join(out, "manifest.json"), "utf8"));
const layers = {
  type: "array",
  items: { type: "array", items: { type: "string" } },
};
const json = (value) => JSON.stringify(value, null, 2) + "\n";

function run(cwd, input, record, task) {
  // Only the prompt goes to stdin. Keep the answer key and other trials
  // outside the working directory, including when resuming a partial run.
  const schemaPath = join(cwd, "schema.json");
  const reply = join(cwd, "reply.json");
  const properties =
    task === "layout"
      ? { app: layers, dev: layers }
      : { choice: { type: "string" }, reason: { type: "string" } };
  writeFileSync(
    schemaPath,
    json({
      type: "object",
      properties,
      required: Object.keys(properties),
      additionalProperties: false,
    }),
  );
  const args = [
    "exec",
    "--ephemeral",
    "--skip-git-repo-check",
    "--sandbox",
    "read-only",
    "--json",
    "--output-schema",
    schemaPath,
    "-o",
    reply,
    "-c",
    "project_doc_max_bytes=0",
    "-c",
    'web_search="disabled"',
    "-c",
    "mcp_servers={}",
    "-c",
    "features={shell_tool=false,unified_exec=false,apps=false,plugins=false,multi_agent=false,multi_agent_v2=false}",
    ...(model ? ["--model", model] : []),
    "-",
  ];
  const { error, status, signal, stdout } = spawnSync("codex", args, {
    cwd,
    input,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "inherit"],
  });
  if (error || status !== 0)
    throw new Error("codex exec failed: " + (error?.code ?? signal ?? status));

  // Only retain token counts. Reject tool use even if the CLI also produced
  // a valid final message.
  let completed = false;
  for (const line of stdout.trim().split("\n")) {
    const event = JSON.parse(line);
    if (typeof event.model === "string") record.model = event.model;
    if (event.type === "turn.completed") {
      completed = true;
      if (event.usage)
        record.usage = Object.fromEntries(
          Object.entries(event.usage).filter(
            ([key, count]) =>
              key.endsWith("_tokens") && Number.isSafeInteger(count),
          ),
        );
    }
    if (
      event.type.startsWith("item.") &&
      !["agent_message", "reasoning", "error"].includes(event.item.type)
    )
      record.error = "Tool use";
  }
  if (!completed) throw new Error("No completed Codex turn");
  if (record.error) return;
  const text = existsSync(reply) ? readFileSync(reply, "utf8") : "";
  try {
    const answer = JSON.parse(text);
    if (task === "layout") {
      layoutDockerfile(answer);
      return answer;
    }
    if (
      typeof answer?.choice === "string" &&
      /^[A-Z]$/.test(answer.choice) &&
      typeof answer.reason === "string" &&
      answer.reason.trim() &&
      Object.keys(answer).length === 2
    )
      return answer;
  } catch {
    // Do not retain a malformed response or JSON parser excerpts.
  }
  record.error = "Invalid answer";
}

for (const { slot, task, digest } of manifest) {
  assert(typeof slot === "string" && /^\d+$/.test(slot), "Invalid trial slot");
  const dir = join(out, slot);
  const path = join(dir, "answer.json");
  if (existsSync(path)) continue;
  const prompt = readFileSync(join(dir, "prompt.txt"));
  if (digest !== undefined)
    assert.equal(
      createHash("sha256").update(prompt).digest("hex"),
      digest,
      "Modified prompt in " + slot,
    );
  const cwd = mkdtempSync(join(tmpdir(), "optimizer-model-"));
  const record = { model: model ?? "default", usage: null, error: null };
  const start = Date.now();
  try {
    const answer = run(cwd, prompt, record, task);
    if (answer) writeFileSync(path, json(answer), { flag: "wx" });
    else process.exitCode = 1;
  } catch (error) {
    record.error =
      error instanceof SyntaxError ? "Invalid Codex stream" : error.message;
    throw new Error(`Trial ${slot}: ${record.error}`);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
    record.elapsedMs = Date.now() - start;
    writeFileSync(join(dir, "usage.json"), json(record));
    console.log(slot, record.error ?? "completed", record.elapsedMs + " ms");
  }
}
