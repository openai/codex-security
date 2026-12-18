import { join } from "node:path";
import type { ToolCallback } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  CodexSdkWorkerExecutor,
  type CodexSdkWorkerModelSettings,
} from "../deep-scan/executor.js";
import { resolveDeepWorkerParentSandbox } from "../deep-scan/parent-sandbox.js";
import { openLocalBoard } from "../kanban/index.ts";
import { statePath } from "../workbench/state-path.js";
import { parentReadGuard, withinLocation } from "./parent-read-guard.ts";

type Extra = Parameters<ToolCallback>[0];
export interface BoardHost {
  pluginRoot: string;
  hostSignal: AbortSignal;
  modelSettings(extra: unknown): CodexSdkWorkerModelSettings;
}

/** Resolve trusted MCP metadata once. No store is opened until openBoard(). */
export function boardRequest(
  host: BoardHost,
  extra: Extra,
  sourceRoot?: string,
) {
  const signal = AbortSignal.any([host.hostSignal, extra.signal]);
  signal.throwIfAborted();
  const parentSandbox = resolveDeepWorkerParentSandbox(
    extra,
    host.pluginRoot,
    sourceRoot,
  );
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
    executor(workerSourceRoot = sourceRoot) {
      if (workerSourceRoot) assertReadable(workerSourceRoot);
      const settings = host.modelSettings(extra);
      const executor = new CodexSdkWorkerExecutor({
        ...settings,
        parentSandbox: {
          ...parentSandbox,
          ...(workerSourceRoot && { sourceReadRoot: workerSourceRoot }),
        },
      });
      if (settings.parentTurn)
        executor.watchParentTurn(settings.parentTurn.threadId);
      return executor;
    },
  };
}
