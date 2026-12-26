import { spawnSync } from "node:child_process";
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { Extractor, ExtractorConfig } from "@microsoft/api-extractor";

const [base, output] = process.argv.slice(2);
if (!base || !output)
  throw new Error(
    "Usage: node sdk/reports/api.mjs <base-directory> <output-directory>",
  );

const entries = { index: ".", server: "./server" };

function extract(checkout, side) {
  const projectFolder = resolve(checkout, "sdk/typescript");
  const packageJsonFullPath = join(projectFolder, "package.json");
  const { exports } = JSON.parse(readFileSync(packageJsonFullPath, "utf8"));
  const reportFolder = resolve(output, side);
  let compilerState;
  for (const [name, entry] of Object.entries(entries)) {
    const config = ExtractorConfig.prepare({
      packageJsonFullPath,
      configObject: {
        projectFolder,
        mainEntryPointFilePath: join(projectFolder, exports[entry].types),
        compiler: {
          overrideTsconfig: {
            extends: "./tsconfig.build.json",
            // Each checkout provides its own ambient Node types.
            compilerOptions: {
              typeRoots: [join(projectFolder, "node_modules/@types")],
            },
            include: [],
            files: Object.values(entries).map((entry) => exports[entry].types),
          },
        },
        newlineKind: "lf",
        apiReport: {
          enabled: true,
          includeForgottenExports: true,
          reportFileName: name,
          // Generate a fresh report for each side without a tracked baseline.
          reportFolder,
          reportTempFolder: reportFolder,
        },
        messages: {
          compilerMessageReporting: { default: { logLevel: "error" } },
          extractorMessageReporting: {
            "ae-forgotten-export": { logLevel: "none" },
            "ae-missing-release-tag": { logLevel: "none" },
            "ae-undocumented": { logLevel: "none" },
          },
          tsdocMessageReporting: { default: { logLevel: "none" } },
        },
      },
    });
    const result = Extractor.invoke(config, {
      compilerState,
      localBuild: true,
    });
    if (!result.succeeded)
      throw new Error(`Failed to extract ${side} ${entry}`);
    compilerState = result.compilerState;

    // Extractor emits these annotations even with ae-undocumented disabled.
    const path = join(reportFolder, `${name}.api.md`);
    const report = readFileSync(path, "utf8")
      .replace(/^ *\/\/ \(undocumented\)\n/gm, "")
      .replace(/^( *\/\/ @.*) \(undocumented\)$/gm, "$1");
    writeFileSync(path, report);
  }
}

extract(base, "base");
extract(".", "current");
const summary = ["## SDK API changes (advisory)", ""];
for (const [name, entry] of Object.entries(entries)) {
  const diff = `${name}.diff`;
  const { error, status } = spawnSync(
    "git",
    [
      "diff",
      "--no-index",
      "--no-ext-diff",
      "--no-textconv",
      "--no-color",
      `--output=${diff}`,
      `base/${name}.api.md`,
      `current/${name}.api.md`,
    ],
    { cwd: output, stdio: "inherit" },
  );
  if (error) throw error;
  if (status !== 0 && status !== 1)
    throw new Error(`Could not compare ${entry}`);
  summary.push(
    `- \`${entry}\` ${status === 0 ? "is unchanged." : `changed. Review \`${diff}\` in the report artifact.`}`,
  );
}
console.log(summary.join("\n"));
if (process.env.GITHUB_STEP_SUMMARY)
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.join("\n") + "\n\n");
