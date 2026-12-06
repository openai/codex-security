import { expect, test } from "bun:test";
import { fileURLToPath } from "node:url";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const name =
  "SDK and CLI startup defer GitHub and Linear clients until they are used";
test(name, async () => {
  if (runTestInSubprocess(import.meta.path, name)) return;
  const loaded = (id: string) =>
    require.cache[fileURLToPath(import.meta.resolve(id))] !== undefined;

  await import("../src/index.js");
  await import("../src/cli.js");
  expect(loaded("@octokit/core")).toBe(false);
  expect(loaded("@linear/sdk")).toBe(false);

  const { createAuthenticatedGitHub } = await import("../src/github.js");
  const github = await createAuthenticatedGitHub("github.com", {
    token: "synthetic",
    environment: {},
  });
  expect(typeof github.request).toBe("function");
  expect(loaded("@octokit/core")).toBe(true);
  expect(loaded("@linear/sdk")).toBe(false);

  const { createLinearClient } = await import("../src/linear.js");
  const linear = await createLinearClient({ apiKey: "synthetic" });
  expect(typeof linear.issue).toBe("function");
  expect(loaded("@linear/sdk")).toBe(true);
});
