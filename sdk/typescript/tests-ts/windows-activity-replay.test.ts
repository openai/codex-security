import { spawnSync } from "node:child_process";
import { mkdir, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { ThreadEvent } from "@openai/codex-sdk";
import { afterAll, expect, mock, test } from "bun:test";
import { ScanCostTracker } from "../src/cost.js";
import { ActivityObservations } from "../src/observed-activities.js";
import {
  observedUncDirectoryAlias,
  sameWindowsActivityDirectory,
  type SameDirectory,
} from "../src/scan-activity.js";
import { readScanLogs } from "../src/scan-logs.js";
import { failedEvents, runEvents } from "./support/api-events.js";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";
import {
  appendRecord,
  completedCommand,
  writeSessionEvents,
} from "./support/usage-rollout.js";

const directories = createTemporaryDirectoriesSync(true);
afterAll(directories.cleanup);

function caseSensitiveParent() {
  if (process.platform !== "win32") return;
  const parent = directories.create("case-sensitive-");
  const fsutil = join(
    process.env["SystemRoot"] ?? "C:\\Windows",
    "System32",
    "fsutil.exe",
  );
  const result = spawnSync(fsutil, [
    "file",
    "setCaseSensitiveInfo",
    parent,
    "enable",
  ]);
  if (result.status === 0) return parent;
  console.warn(
    "Skipping the distinct NTFS sibling fixture because fsutil could not enable directory case sensitivity.",
  );
}
const distinctParent = caseSensitiveParent();

async function checkDriveReplay(parent: string, distinct: boolean) {
  const repository = join(parent, "Repo");
  const candidate = join(parent, "repo");
  await mkdir(repository);
  if (distinct) await mkdir(candidate);
  const selected = await stat(repository, { bigint: true });
  const alternate = await stat(candidate, { bigint: true });
  expect(selected.ino).not.toBe(0n);
  expect(selected.dev === alternate.dev && selected.ino === alternate.ino).toBe(
    !distinct,
  );

  await mkdir(join(candidate, "Src"));
  await writeFile(join(candidate, "Src", "App.ts"), "");
  await checkActivityReplay(
    repository,
    candidate,
    sameWindowsActivityDirectory,
    distinct,
    () => rm(parent, { recursive: true }),
  );
}

async function checkActivityReplay(
  repository: string,
  selected: string,
  verify: SameDirectory,
  distinct = false,
  removeCheckout?: () => Promise<void>,
) {
  const home = directories.create("activity-replay-");
  const path = selected + "\\Src\\App.ts";
  const expected = distinct ? [] : ["Src/App.ts"];
  const scanId = "scan-activity";
  const threadId = "parent";
  const workerId = "worker";
  const check = Object.assign(mock(verify), {
    observedUnc: verify.observedUnc,
  });
  const activityObservations = new ActivityObservations(
    home,
    scanId,
    repository,
    check,
  );
  const options = { codexHome: home, model: "gpt-5.6-sol", repository };
  const workerPaths: string[][] = [];
  const tracker = new ScanCostTracker({
    ...options,
    activityObservations,
    onActivity: (activity) => workerPaths.push(activity.paths),
  });
  tracker.beginParentTurn();
  const timestamp = new Date().toISOString();
  const parent = await writeSessionEvents(home, threadId, [], { timestamp });
  const command = {
    type: "response_item",
    timestamp,
    payload: {
      type: "local_shell_call",
      call_id: "argv",
      action: { type: "exec", command: ["type", path] },
    },
  };
  await writeSessionEvents(home, workerId, [command], {
    timestamp,
    parent: threadId,
  });

  async function* liveEvents(): AsyncGenerator<ThreadEvent> {
    yield { type: "thread.started", thread_id: threadId };
    yield completedCommand(`type "${path}"`, "", "sdk-read");
    yield* failedEvents("end of activity fixture");
  }
  const livePaths: string[][] = [];
  await expect(
    runEvents(home, liveEvents(), {
      scanId,
      activityObservations,
      onActivity: (activity) => livePaths.push(activity.paths),
    }),
  ).rejects.toThrow("end of activity fixture");
  expect(livePaths).toEqual([expected]);

  tracker.start(threadId);
  try {
    await tracker.refresh();
    expect(workerPaths).toEqual([expected]);
    await removeCheckout?.();
    // An identical native row in the parent must not inherit the worker's paths.
    await appendRecord(parent, command);
  } finally {
    await tracker.stop();
  }
  expect(check).toHaveBeenCalledTimes(2);

  const logs = await readScanLogs({ codexHome: home, threadId, scanId });
  const session = logs.sessions.find((row) => row.threadId === threadId);
  const observation = {
    id: "sdk-read",
    kind: "command",
    status: "completed",
    paths: expected,
  } as const;
  expect(session?.observedActivities ?? []).toEqual(
    distinct ? [] : [observation],
  );
  expect(logs.events).toContainEqual({ threadId, event: command });
  const recorded = distinct ? {} : { paths: expected };
  expect(logs.events).toContainEqual({
    threadId: workerId,
    event: command,
    ...recorded,
  });
  const replayPaths: string[][] = [];
  const resumed = new ScanCostTracker({
    ...options,
    activityObservations: new ActivityObservations(home, scanId, repository),
    onActivity: (activity) => replayPaths.push(activity.paths),
  });
  resumed.start(threadId);
  await resumed.stop();
  expect(replayPaths).toEqual([expected]);
}

test.skipIf(process.platform !== "win32")(
  "replays an observed Windows drive directory alias after checkout removal",
  async () => {
    await checkDriveReplay(directories.create("checkout-"), false);
  },
);
test.skipIf(!distinctParent)(
  "excludes a distinct NTFS sibling from live and replayed activity (requires directory case sensitivity)",
  async () => {
    await checkDriveReplay(distinctParent!, true);
  },
);

test("replays drive activity without consulting the original checkout", async () => {
  await checkActivityReplay(
    "C:/Work/Repo",
    "C:/WORK/REPO",
    (_root, candidate) => candidate === "C:/WORK/REPO",
  );
});

test("keeps the startup-observed share path in live and saved activity", async () => {
  const root = "//shared.invalid/Team/Project";
  const selected = "//shared.invalid/Team/project";
  const verify = observedUncDirectoryAlias(selected, root);
  if (!verify) throw new Error("Expected a checkout alias");
  await checkActivityReplay(root, selected, verify);
});

test("does not treat an unobserved share spelling as the checkout", async () => {
  const root = "//shared.invalid/Team/Project";
  const verify = observedUncDirectoryAlias(
    "//shared.invalid/Team/project",
    root,
  );
  if (!verify) throw new Error("Expected a checkout alias");
  await checkActivityReplay(
    root,
    "//shared.invalid/TEAM/Project",
    verify,
    true,
  );
});
