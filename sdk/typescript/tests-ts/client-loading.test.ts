import { expect, test } from "bun:test";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const name =
  "SDK and CLI startup defer GitHub and Linear clients until they are used";
test(name, async () => {
  if (runTestInSubprocess(import.meta.path, name)) return;
  const clients = ["@octokit/core", "@linear/sdk"];
  const loaded = () =>
    clients.filter((id) => require.cache[require.resolve(id)]);

  await import("../src/index.js");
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
