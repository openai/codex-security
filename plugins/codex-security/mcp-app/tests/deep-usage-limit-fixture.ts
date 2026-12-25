import { importPluginSource } from "./import-module.ts";
import {
  type createWorkbenchFixture,
  createWorkerFixture,
} from "./workbench-command-fixture.ts";

const { deepScanCommand } = await importPluginSource(
  "src/workbench/deep-state.ts",
);
type Fixture = Pick<
  Awaited<ReturnType<typeof createWorkbenchFixture>>,
  "request" | "state"
>;
export const quota = "You’ve hit your usage limit. Try again later.";

export const begin = (f: Fixture, fields: object = f.request) =>
  deepScanCommand("begin-deep-scan", f.state, {
    workflowVersion: "deep-scan-mcp/v1",
    ...fields,
  });

export async function launchDeepScan(fixture: Fixture) {
  const { state, request } = fixture;
  const { deepScan: run } = await begin(fixture, {
    ...request,
    model: "original",
    reasoningEffort: "high",
  });
  const { scanId } = run;
  const owner = { scanId, threadId: request.threadId };
  const start = (coordinatorGeneration?: number, fields = {}) =>
    begin(fixture, {
      ...owner,
      model: "later",
      reasoningEffort: "max",
      coordinatorGeneration,
      ...fields,
    });
  const claim = () =>
    deepScanCommand("claim-deep-scan-coordinator", state, owner);
  const pause = async (coordinatorGeneration = 2, message = quota) => {
    const { deepScan } = await deepScanCommand("fail-deep-scan", state, {
      scanId,
      coordinatorGeneration,
      message,
      deepStatus: "usage_limit",
    });
    return deepScan;
  };
  const dispatch = async (label: string, coordinatorGeneration = 2) => {
    const work = await createWorkerFixture(run, label, "discovery");
    const { id: workerId, resultPath, ...worker } = work;
    const update = (status: string, fields = {}) =>
      deepScanCommand("upsert-deep-scan-worker", state, {
        ...worker,
        workerId,
        status,
        coordinatorGeneration,
        ...fields,
      });
    await update("running");
    const fail = (errorMessage: string) =>
      update("failed", { terminalFailure: true, errorMessage });
    return { update, resultPath, fail };
  };
  await claim();
  return { start, claim, pause, dispatch, owner };
}
