import { join } from "node:path";
import type { ToolCallback } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  CodexSdkWorkerExecutor,
  type CodexSdkWorkerModelSettings,
} from "../deep-scan/executor.js";
import { resolveDeepWorkerParentSandbox } from "../deep-scan/parent-sandbox.js";
import type { SnapshotEndpoint } from "../kanban/thorough/snapshot-tools.ts";
import { requireSqlite } from "../sqlite.js";
import { statePath } from "../workbench/state-path.js";

type Extra = Parameters<ToolCallback>[0];
export interface BoardHost {
  pluginRoot: string;
  hostSignal: AbortSignal;
  isSubagent(extra: unknown): boolean;
  modelSettings(extra: unknown): CodexSdkWorkerModelSettings;
}

/** Resolve trusted MCP metadata once. No store is opened until openBoard(). */
export async function boardRequest(
  host: BoardHost,
  extra: Extra,
  sourceRoot?: string,
) {
  const signal = AbortSignal.any([host.hostSignal, extra.signal]);
  signal.throwIfAborted();
  if (host.isSubagent(extra))
    throw new Error(
      "Use the parent session to manage scans and read their results.",
    );
  const parentSandbox = resolveDeepWorkerParentSandbox(
    extra,
    host.pluginRoot,
    sourceRoot,
  );
  requireSqlite();
  const [{ parentReadGuard, withinLocation }, { openLocalBoard }] =
    await Promise.all([
      import("./parent-read-guard.ts"),
      import("../kanban/index.ts"),
    ]);
  signal.throwIfAborted();
  const assertReadable = parentReadGuard(parentSandbox);
  const dataDir = join(statePath(host.pluginRoot).stateDirectory, "kanban");
  if (sourceRoot) {
    assertReadable(sourceRoot);
    if (withinLocation(sourceRoot, dataDir))
      throw new Error(
        "Choose a plugin state directory outside the read-only scan target.",
      );
  }
  return {
    dataDir,
    signal,
    assertReadable,
    openBoard: () => {
      signal.throwIfAborted();
      return openLocalBoard({ dataDir });
    },
    executor(reviewReader?: SnapshotEndpoint) {
      if (reviewReader) assertReadable(reviewReader.workspace);
      const settings = host.modelSettings(extra);
      const executor = new CodexSdkWorkerExecutor({
        ...settings,
        parentSandbox,
        reviewReader,
      });
      if (settings.parentTurn)
        executor.watchParentTurn(settings.parentTurn.threadId);
      return executor;
    },
  };
}
