import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { compare, docker, remove, withCleanup } from "../scripts/compare.mjs";

export async function demo() {
  const tags = [];
  async function build(target) {
    const tag = `codex-security-demo:${randomUUID()}`;
    await docker(
      "build",
      "--network=none",
      "-q",
      "--target",
      target,
      "-t",
      tag,
      fileURLToPath(new URL(".", import.meta.url)),
    );
    tags.push(tag);
    return docker("image", "inspect", "-f", "{{.Id}}", tag);
  }
  let report;
  return withCleanup(
    async () => {
      const source = await build("original");
      const probe = await build("probe");
      const dev = await build("dev");
      report = await compare({
        source,
        probe,
        state: ["/data"],
        checks: ["order", "phase"],
        candidates: [
          source,
          await build("broken"),
          await build("rewrite"),
          await build("larger"),
          await build("app"),
        ].map((app) => ({
          app,
          dev,
        })),
      });
      return report;
    },
    async () => {
      if (!tags.length) return;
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
    for (const [label, image] of Object.entries({
      Original: source,
      Selected: selected,
    })) {
      for (const run of image.deployments) {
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
