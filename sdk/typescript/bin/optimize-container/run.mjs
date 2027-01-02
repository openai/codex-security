import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { compare, withDocker } from "./scripts/compare.mjs";
import { runDemo } from "./demo/run.mjs";

function readJSON(path, label) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new Error(`Cannot read ${label} as JSON`);
  }
}

// Only the reviewer supplies the plan. A proposal supplies the array itself,
// never an object to merge into the plan or a path to another proposal.
export function readPlan(path) {
  const plan = readJSON(path, "comparison plan");
  const services = Array.isArray(plan?.services) ? plan.services : [plan];
  for (const service of services) {
    const file = service?.proposal;
    if (file === undefined) continue;
    if (service.candidates !== undefined)
      throw new Error("Use either proposal or candidates for a service");
    if (!Array.isArray(service.validation) || !service.validation.length)
      throw new Error("A proposal requires a reserved validation workload");
    // Stay inside the plan directory excluded from trusted Docker resolution.
    if (typeof file !== "string" || !file || /[\\/:\0]/.test(file))
      throw new Error("Expected a proposal filename beside the plan");
    const proposal = join(dirname(realpathSync.native(path)), file);
    if (!lstatSync(proposal, { throwIfNoEntry: false })?.isFile())
      throw new Error("Expected a regular proposal file beside the plan");
    service.candidates = readJSON(proposal, "candidate proposal");
    delete service.proposal;
  }
  return plan;
}

export async function run(args, cliName) {
  const [flag, path] = args;
  const usage = `${cliName} optimize-container (--skill | --demo | --plan FILE)`;
  if (args.length === 1) {
    if (flag === "--help") {
      console.log(usage);
      return 0;
    }
    if (flag === "--skill") {
      const skill = readFileSync(new URL("SKILL.md", import.meta.url), "utf8");
      process.stdout.write(
        skill.replaceAll(
          "codex-security optimize-container",
          `${cliName} optimize-container`,
        ),
      );
      return 0;
    }
    if (flag === "--demo") return withDocker(undefined, runDemo);
  }
  if (args.length !== 2 || flag !== "--plan" || !path || path.startsWith("-")) {
    console.error(usage);
    return 2;
  }

  let plan;
  try {
    plan = readPlan(path);
  } catch (error) {
    console.error(error.message);
    return 2;
  }
  const result = await withDocker(path, () => compare(plan));
  console.log(JSON.stringify(result, null, 2));
  return result.selected ? 0 : 1;
}
