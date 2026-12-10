import { expect, test } from "bun:test";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const clients = ["@octokit/core", "@linear/sdk"];
const loaded = () => clients.filter((id) => require.cache[require.resolve(id)]);

const sdk = "SDK binds both clients before a host can delegate a scan";
test(sdk, async () => {
  if (runTestInSubprocess(import.meta.path, sdk)) return;
  expect(loaded()).toEqual([]);
  await import("../src/index.js");
  expect(loaded()).toEqual(clients);
});

const cli = "CLI startup defers GitHub and Linear clients until they are used";
test(cli, async () => {
  if (runTestInSubprocess(import.meta.path, cli)) return;
  await import("../src/cli.js");
  expect(loaded()).toEqual([]);

  const { createAuthenticatedGitHub } = await import("../src/github.js");
  const github = await createAuthenticatedGitHub("github.com", {
    token: "synthetic",
    environment: {},
  });
  expect(typeof github.request).toBe("function");
  expect(loaded()).toEqual(["@octokit/core"]);

  const { createLinearClient } = await import("../src/linear.js");
  const linear = await createLinearClient({ apiKey: "synthetic" });
  expect(typeof linear.issue).toBe("function");
  expect(loaded()).toEqual(clients);
});
