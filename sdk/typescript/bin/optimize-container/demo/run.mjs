import { randomUUID } from "node:crypto";
import { compare, docker, remove, withCleanup } from "../scripts/compare.mjs";

export async function buildImage(
  tags,
  target,
  context,
  { dockerfile, args = {} } = {},
) {
  const tag = "codex-security-optimizer:" + randomUUID();
  await docker(
    "build",
    "--network=none",
    "-q",
    "-t",
    tag,
    "--target",
    target,
    ...(dockerfile ? ["-f", dockerfile] : []),
    ...Object.entries(args).flatMap(([key, value]) => [
      "--build-arg",
      key + "=" + value,
    ]),
    context,
  );
  tags.push(tag);
  return docker("image", "inspect", "-f", "{{.Id}}", tag);
}

export async function demo() {
  const tags = [];
  const build = (target) => buildImage(tags, target, import.meta.dirname);
  let report;
  return withCleanup(
    async () => {
      const source = await build("original");
      const probe = await build("probe");
      const dev = await build("dev");
      const rewrite = await build("rewrite");
      report = await compare({
        source,
        probe,
        state: ["/data"],
        checks: ["order", "phase", "stateRead", "stateWrite"],
        candidates: [
          { app: source, dev },
          { app: await build("broken"), dev },
          { app: rewrite, dev: rewrite },
          { app: await build("larger"), dev },
          { app: await build("app"), dev },
        ],
      });
      return report;
    },
    async () => {
      try {
        await remove("image", tags);
      } catch (error) {
        if (!report) throw error;
        report.error = error.message;
        report.selected = null;
      }
    },
  );
}

export async function runDemo() {
  const result = await demo();
  console.log(JSON.stringify(result, null, 2));
  const { source, selected, candidates } = result;
  if (!selected || selected !== candidates.at(-1) || selected.savedBytes <= 0) {
    console.error(
      "The demo did not select the smaller app. See the JSON report.",
    );
    return 1;
  } else {
    console.error(
      `Image size: ${source.bytes} → ${selected.bytes} bytes (${((100 * selected.savedBytes) / source.bytes).toFixed(1)}% smaller)`,
    );
    console.error(
      `Saved ${selected.savings.pairSavedBytes} bytes with app and dev installed together and ${selected.savings.afterOneUpdateSavedBytes} bytes for production including one estimated update.`,
    );
    for (const [label, deployments] of Object.entries({
      Original: source.deployments,
      Selected: selected.deployments,
      Dev: selected.devDeployments,
    })) {
      for (const run of deployments) {
        const { uids, capEff, capBnd, noNewPrivs, seccomp } = run.after;
        console.error(
          `${label} ${run.upgrade ? "upgrade " : ""}${run.phase}: ${result.checks.length} checks passed; UID=${uids[1]} CapEff=${capEff} CapBnd=${capBnd} NoNewPrivs=${noNewPrivs} Seccomp=${seccomp} ReadonlyRootfs=${run.runtime.ReadonlyRootfs} Privileged=${run.runtime.Privileged}`,
        );
      }
    }
    console.error(
      `Dev shell passed. Vulnerabilities: ${result.vulnerabilities}. See JSON for pre-workload samples and rejected builds.`,
    );
  }
  return 0;
}
