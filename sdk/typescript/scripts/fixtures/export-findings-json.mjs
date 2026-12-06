import assert from "node:assert/strict";

const [input, sdk = "@openai/codex-security", outcome] = process.argv.slice(2);
const { exportArtifact, CodexSecurityError } = await import(sdk);
const source = JSON.parse(input);
const result = exportArtifact({ source, format: "json", output: "-" });
if (outcome === "reject") await assert.rejects(result, CodexSecurityError);
else assert.deepEqual(await result, { path: null, provenance: null });
