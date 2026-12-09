import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { compare } from "../scripts/compare.mjs";

export function demo() {
  const tags = [];
  function build(target) {
    const tag = `codex-security-demo:${randomUUID()}`;
    execFileSync("docker", [
      "build",
      "--network=none",
      "-q",
      "--target",
      target,
      "-t",
      tag,
      fileURLToPath(new URL(".", import.meta.url)),
    ]);
    tags.push(tag);
    return execFileSync("docker", ["image", "inspect", "-f", "{{.Id}}", tag], {
      encoding: "utf8",
    }).trim();
  }
  try {
    const source = build("original");
    const probe = build("probe");
    const dev = build("dev");
    return compare({
      source,
      probe,
      state: ["/data"],
      checks: ["order", "phase"],
      candidates: [source, build("broken"), build("larger"), build("app")].map(
        (app) => ({
          app,
          dev,
        }),
      ),
    });
  } finally {
    if (tags.length) execFileSync("docker", ["image", "rm", ...tags]);
  }
}

export function runDemo() {
  const result = demo();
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
          `${label} ${run.phase}: ${result.checks.length} checks passed; UID=${uids[1]} CapEff=${capEff} CapBnd=${capBnd} NoNewPrivs=${noNewPrivs} Seccomp=${seccomp} ReadonlyRootfs=${run.runtime.ReadonlyRootfs} Privileged=${run.runtime.Privileged}`,
        );
      }
    }
    console.error(
      `Dev shell passed. Vulnerabilities: ${result.vulnerabilities}. See JSON for pre-workload samples and rejected builds.`,
    );
  }
  return 0;
}
