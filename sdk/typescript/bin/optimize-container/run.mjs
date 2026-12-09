import { readFileSync } from "node:fs";
import { compare } from "./scripts/compare.mjs";
import { runDemo } from "./demo/run.mjs";

export function run(args) {
  const [flag, action, path] = args;
  const usage =
    "codex-security optimize-container --experimental (--skill | --demo | --plan FILE)";
  if (args.length === 1 && flag === "--help") {
    console.log(usage);
    return 0;
  }
  if (flag === "--experimental") {
    if (args.length === 2 && action === "--skill") {
      process.stdout.write(readFileSync(new URL("SKILL.md", import.meta.url)));
      return 0;
    }
    if (args.length === 2 && action === "--demo") return runDemo();
    if (
      args.length === 3 &&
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
      const result = compare(plan);
      console.log(JSON.stringify(result, null, 2));
      return result.selected ? 0 : 1;
    }
  }
  console.error(usage);
  return 2;
}
