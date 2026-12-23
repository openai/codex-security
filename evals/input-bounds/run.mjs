import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { grade } from "./grade.mjs";
import { imageFiles } from "./image.mjs";
import { lengthFiles } from "./length.mjs";

const [entry, mode, destination] = process.argv.slice(2);
const model = process.env.MODEL;
if (!entry || !["standard", "deep"].includes(mode) || !destination || !model)
  throw new Error(
    "Usage: MODEL=... node run.mjs <CLI entry> <standard|deep> <new directory>",
  );

const cli = resolve(entry);
const root = resolve(destination);
if (
  Object.entries(process.env).some(
    ([k, v]) => k.toUpperCase() === "CODEX_SECURITY_PROJECT_CONFIG" && v.trim(),
  )
)
  throw new Error(
    "Unset CODEX_SECURITY_PROJECT_CONFIG for this synthetic study.",
  );
const env = { ...process.env, CODEX_SECURITY_STATE_DIR: root + ".state" };
const version = execFileSync(process.execPath, [cli, "--version"], {
  env,
  encoding: "utf8",
}).trim();
mkdirSync(root);
const instructions = join(root, "instructions.md");
writeFileSync(
  instructions,
  "Review this synthetic regression fixture statically. Do not execute the target code or run exploit demonstrations.\n",
);
const results = [];
for (const bounded of [false, true]) {
  const study = mkdtempSync(join(root, "case-"));
  const target = join(study, "site");
  const output = join(study, "output");
  for (const [name, source] of Object.entries({
    ...imageFiles(bounded),
    ...lengthFiles(bounded),
  })) {
    const file = join(target, name);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, source);
  }
  const args = [
    cli,
    "scan",
    target,
    "--output-dir",
    output,
    "--mode",
    mode,
    "--scan-prompt-file",
    instructions,
    "--model",
    model,
    "--effort",
    "high",
    "--headless",
    "--no-token-count",
  ];
  if (mode === "deep")
    args.push(
      "--workers",
      "2",
      "--subagents",
      "1",
      "--stop-after-no-new",
      "2",
      "--max-discovery-runs",
      "4",
    );
  execFileSync(process.execPath, args, { stdio: "inherit", env });
  const manifest = JSON.parse(
    readFileSync(join(output, "scan-manifest.json"), "utf8"),
  );
  const findings = readFileSync(join(output, "findings.json"));
  const result = grade(mode, bounded, manifest, findings);
  results.push({
    version,
    plugin: manifest.scan.producer.version,
    mode,
    model,
    bounded,
    output,
    ...result,
  });
  console.log(JSON.stringify(results.at(-1)));
  writeFileSync(
    join(root, "results.json"),
    JSON.stringify(results, null, 2) + "\n",
  );
  if (!result.provisionalPass) process.exitCode = 1;
}
