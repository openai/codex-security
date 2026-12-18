import { readFileSync } from "node:fs";
import { compare, withDocker } from "./scripts/compare.mjs";
import { runDemo } from "./demo/run.mjs";

export async function run(args, cliName) {
  const [flag, action, path] = args;
  const usage = `${cliName} optimize-container --experimental (--skill | --demo | --plan FILE)`;
  if (args.length === 1 && flag === "--help") {
    console.log(usage);
    return 0;
  }
  if (flag === "--experimental") {
    if (args.length === 2 && action === "--skill") {
      const skill = readFileSync(new URL("SKILL.md", import.meta.url), "utf8");
      process.stdout.write(
        skill.replaceAll(
          "codex-security optimize-container",
          `${cliName} optimize-container`,
        ),
      );
      return 0;
    }
    if (args.length === 2 && action === "--demo")
      return withDocker(undefined, runDemo);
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
      const result = await withDocker(path, () => compare(plan));
      console.log(JSON.stringify(result, null, 2));
      return result.selected ? 0 : 1;
    }
  }
  console.error(usage);
  return 2;
}
