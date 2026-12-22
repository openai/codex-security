import { fileURLToPath } from "node:url";
import { importSource } from "../import-module.ts";

const source = new URL("../../src/deep-scan/executor.ts", import.meta.url);
export const executor: typeof import("../../src/deep-scan/executor.js") =
  await importSource(fileURLToPath(source), {
    define: { "import.meta.url": JSON.stringify(source.href) },
  });

export const {
  CodexSdkWorkerExecutor,
  resolveCodexPath,
  workerPermissionProfile,
  snapshotWorkerEnvironment,
  appendItemDiagnostic,
  bindCodexExecutable,
  verifyBoundCodexExecutable,
} = executor;
