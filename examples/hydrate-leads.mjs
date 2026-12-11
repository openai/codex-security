// Run from the Codex Security checkout after building the TypeScript SDK.
import { writeFile } from "node:fs/promises";
import { hydrateLeadSarif } from "../sdk/typescript/dist/index.js";

const [repository, input, output] = process.argv.slice(2);
if (!repository || !input || !output || process.argv.length !== 5)
  throw new Error(
    "Usage: node examples/hydrate-leads.mjs REPOSITORY INPUT.sarif OUTPUT.sarif",
  );

const { report, ...summary } = await hydrateLeadSarif(repository, input);
await writeFile(output, JSON.stringify(report) + "\n", {
  flag: "wx",
  mode: 0o600,
});
console.log(JSON.stringify(summary, null, 2));
