import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "bun:test";

test("SDK startup defers GitHub and Linear clients until they are used", () => {
  const probe = `
    import assert from "node:assert/strict";
    const loaded = name => Object.keys(require.cache).some(
      path => path.replaceAll(String.fromCharCode(92), "/").includes(name)
    );
    await import("./src/index.ts");
    assert.equal(loaded("@octokit/core"), false, "SDK startup loaded Octokit");
    assert.equal(loaded("@linear/sdk"), false, "SDK startup loaded Linear");

    const { createAuthenticatedGitHub } = await import("./src/github.ts");
    const github = await createAuthenticatedGitHub("github.com", {token: "synthetic", environment: {}});
    assert.equal(typeof github.request, "function");
    assert.equal(loaded("@octokit/core"), true, "GitHub did not load Octokit");
    assert.equal(loaded("@linear/sdk"), false, "GitHub loaded Linear");

    const { createLinearClient } = await import("./src/linear.ts");
    const linear = await createLinearClient({apiKey: "synthetic"});
    assert.equal(typeof linear.issue, "function");
    assert.equal(loaded("@linear/sdk"), true, "Linear did not load its SDK");
  `;
  const result = spawnSync(process.execPath, ["--eval", probe], {
    cwd: fileURLToPath(new URL("..", import.meta.url)),
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
