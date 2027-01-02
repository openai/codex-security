import { importSource } from "../import-module.ts";
export const {
  CODEX_SANDBOX_STATE_META_CAPABILITY,
  resolveDeepWorkerParentSandbox,
  resolveDeepWorkerScratchAccess,
}: typeof import("../../src/deep-scan/parent-sandbox.js") = await importSource(
  "src/deep-scan/parent-sandbox.ts",
);
