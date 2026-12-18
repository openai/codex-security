import { readFileSync } from "node:fs";
import { compare, withDocker } from "./scripts/compare.mjs";
import { runDemo } from "./demo/run.mjs";

export async function run(args) {
  const [action, path] = args;
  const usage =
    "codex-security optimize-container (--skill | --demo | --plan FILE)";
  if (args.length === 1 && action === "--help") {
    console.log(usage);
    return 0;
  }
  if (args.length === 1 && action === "--skill") {
    process.stdout.write(readFileSync(new URL("SKILL.md", import.meta.url)));
    return 0;
  }
  if (args.length === 1 && action === "--demo")
    return withDocker(undefined, runDemo);
  if (
    args.length === 2 &&
    action === "--plan" &&
    path &&
    !path.startsWith("-")
  ) {
    let plan;
    try {
      plan = JSON.parse(readFileSync(path, "utf8"));
    } catch {
      console.error("Cannot read comparison plan as JSON");
      return 2;
    }
    const result = await withDocker(path, () => compare(plan));
    console.log(JSON.stringify(result, null, 2));
    return result.selected ? 0 : 1;
  }
  console.error(usage);
  return 2;
}
