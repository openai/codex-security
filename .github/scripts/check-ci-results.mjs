import { pathToFileURL } from "node:url";

export function failedChecks(needs) {
  if (needs["classify-changes"]?.result !== "success")
    return ["classify-changes"];
  const selected = needs["classify-changes"].outputs;
  if (selected["source-run"]) return [];
  let required;
  try {
    required = JSON.parse(selected.required);
  } catch {
    return ["required classification"];
  }
  if (required?.["static-checks"] !== true) return ["required classification"];
  const failures = [];
  for (const name of new Set([
    ...Object.keys(required),
    ...Object.keys(needs),
  ])) {
    if (name === "classify-changes") continue;
    if (typeof required[name] !== "boolean") return [`${name} classification`];
    if (!required[name]) continue;
    if (
      needs[name]?.result !== "success" ||
      (name === "action-ci" && needs[name].outputs?.passed !== "true")
    )
      failures.push(name);
  }
  return failures;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const needs = JSON.parse(process.env.CI_RESULTS);
  const failures = failedChecks(needs);
  if (failures.length) {
    const details = failures.map((name) => {
      if (name.endsWith(" classification"))
        return `${name} (missing or invalid)`;
      const result = needs[name]?.result;
      if (name === "action-ci" && result === "success")
        return `${name} (passed output was not "true")`;
      return `${name} (${result || "missing result"})`;
    });
    console.error(`Required CI checks did not pass: ${details.join(", ")}`);
    process.exitCode = 1;
  } else console.log("All selected required CI checks passed.");
}
