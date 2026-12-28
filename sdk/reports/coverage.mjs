import { execFileSync } from "node:child_process";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [artifacts, output] = process.argv.slice(2);

function sdkLines(path) {
  if (!existsSync(path)) return "";
  const lines = [];
  let sdk = false;
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    if (line.startsWith("SF:")) {
      if (sdk) return ""; // The previous SDK record has no terminator.
      sdk = line.startsWith("SF:src/") && !line.split("/").includes("..");
      if (sdk) lines.push(`SF:sdk/typescript/${line.slice(3)}`);
    } else if (sdk && line.startsWith("DA:")) {
      lines.push(line);
    } else if (sdk && line === "end_of_record") {
      lines.push(line);
      sdk = false;
    }
  }
  if (sdk || !lines.some((line) => line.startsWith("DA:"))) return "";
  return lines.join("\n") + "\n";
}

function report(temp) {
  const lcov = join(temp, "lcov.info");
  const json = join(temp, "stats.json");
  const missing = [];
  for (let i = 1; i <= 6; i++) {
    const name = `bun-Linux-${i}`;
    const data = sdkLines(
      join(artifacts, name, "sdk/typescript/coverage/lcov.info"),
    );
    // One LCOV input sums hits across shards even when their measured lines differ.
    if (data) appendFileSync(lcov, data);
    else missing.push(name);
  }
  if (missing.length) {
    return {
      summary: `Coverage unavailable. Missing or incomplete SDK data for ${missing.join(", ")}.`,
    };
  }

  const detail = execFileSync(
    "diff-cover",
    [
      lcov,
      "--compare-branch=HEAD^1",
      "--diff-range-notation=..",
      "--ignore-staged",
      "--ignore-unstaged",
      "--total-percent-float",
      `--format=json:${json}`,
    ],
    { encoding: "utf8" },
  );
  const stats = JSON.parse(readFileSync(json, "utf8"));
  const measured = stats.total_num_lines;
  if (!measured)
    return { summary: "No changed SDK source lines were measured." };
  const covered = measured - stats.total_num_violations;
  return {
    summary: `Tests covered ${covered} of ${measured} changed SDK source lines (${stats.total_percent_covered}%). Lines absent from LCOV are excluded.`,
    detail,
  };
}

const temp = mkdtempSync(join(tmpdir(), "sdk-coverage-"));
try {
  const { summary, detail = "" } = report(temp);
  mkdirSync(output, { recursive: true });
  writeFileSync(join(output, "coverage.txt"), summary + "\n" + detail);
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(
      process.env.GITHUB_STEP_SUMMARY,
      `## SDK diff coverage\n\n${summary}\n\n`,
    );
  }
} finally {
  rmSync(temp, { recursive: true, force: true });
}
