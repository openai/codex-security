import { expect, onTestFinished, test } from "bun:test";
import { hash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { JsonObject } from "../src/config.js";
import {
  DependencyAttemptStore,
  dependencyRecordHash,
} from "../src/validation/attempt-store.js";
import { createDependencySourceTools } from "../src/validation/analyzers/repository/source-evidence.js";
import { git, initGitFixture } from "./git-fixture.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

function attemptStore() {
  const store = new DependencyAttemptStore(":memory:");
  onTestFinished(() => store.close());
  return store;
}

type Options = Parameters<typeof createDependencySourceTools>[0];
function sourceTools(options: Options) {
  const tools = createDependencySourceTools(options);
  return {
    fetch: tools.find((t) => t.name === "fetch-source")!.run,
    read: tools.find((t) => t.name === "read-source")!.run,
  };
}

test("captures a pinned public source or advisory once and binds only actual line ranges to receipts", async () => {
  await using temp = await scopedTemporaryDirectory("dependency-source-");
  const source = "\uFEFFfirst\r\nsecond\n";
  const captures: JsonObject[] = [];
  const calls: string[] = [];
  const options: Options = {
    store: attemptStore(),
    repository: temp.path,
    async fetcher(url, init) {
      calls.push(url);
      expect(init).toMatchObject({ credentials: "omit", redirect: "error" });
      return new Response(Buffer.from(source));
    },
    recordExcerpt(excerpt) {
      captures.push(excerpt);
      return "test-receipt";
    },
  };
  const tools = sourceTools(options);
  const request = {
    kind: "github",
    owner: "example",
    repository: "decoder",
    commit: "a".repeat(40),
    path: "src/file with spaces.c",
  };
  const [first, second] = await Promise.all([
    tools.fetch(request),
    tools.fetch(request),
  ]);
  expect(first).toEqual(second);
  expect(first).toMatchObject({ sha256: hash("sha256", source) });
  expect(first).not.toHaveProperty("source");
  const reopened = sourceTools(options);
  expect(await reopened.fetch(request)).toEqual(first);
  expect(calls).toEqual([
    `https://raw.githubusercontent.com/example/decoder/${request.commit}/src/file%20with%20spaces.c`,
  ]);
  const sourceId = String(first["sourceId"]);
  expect(await reopened.read({ sourceId, search: "second" })).toMatchObject({
    matchingLines: [2],
  });
  expect(captures).toHaveLength(0);
  expect(
    await reopened.read({ sourceId, startLine: 1, endLine: 9 }),
  ).toMatchObject({
    startLine: 1,
    endLine: 2,
    text: source,
    receiptId: "test-receipt",
  });
  expect(captures).toHaveLength(1);
  expect(captures[0]).toMatchObject({
    request,
    sourceId,
    text: source,
    endLine: 2,
  });
  await expect(
    reopened.read({ sourceId, startLine: 3, endLine: 4 }),
  ).rejects.toThrow();
  for (const invalid of [
    { ...request, path: "../private" },
    { ...request, path: "src\\file.c" },
    { ...request, path: "/private" },
    { ...request, repository: ".." },
    { ...request, owner: "example/other" },
    { ...request, commit: "main" },
    { kind: "npm", name: "decoder", version: "1.2.3", path: "index.js" },
  ])
    await expect(tools.fetch(invalid)).rejects.toThrow();
  expect(calls).toHaveLength(1);
  let attempts = 0;
  const partial = sourceTools({
    ...options,
    fetcher: async () =>
      ++attempts === 1
        ? new Response("incomplete", { status: 206 })
        : new Response(source),
  });
  const retry = { ...request, path: "partial" };
  const fail = () =>
    partial.fetch(retry).catch((error: Error) => error.message);
  for (const message of await Promise.all([fail(), fail()]))
    expect(message).toContain("HTTP 206");
  expect(await partial.fetch(retry)).toMatchObject({ sha256: first["sha256"] });
  const { store } = options;
  const requestId = dependencyRecordHash(retry);
  store.set("source-request", requestId, "0".repeat(64));
  await expect(partial.fetch(retry)).rejects.toThrow("Unknown source evidence");
  store.set("source-request", requestId, sourceId);
  await expect(partial.fetch(retry)).rejects.toThrow("does not match");
  const artifact = store.get("source-artifact", sourceId);
  if (!artifact) throw new Error("Expected saved source.");
  store.set("source-artifact", sourceId, {
    ...artifact,
    source: "changed",
  });
  await expect(
    reopened.read({ sourceId, startLine: 1, endLine: 1 }),
  ).rejects.toThrow("Saved source evidence changed");
  expect(captures).toHaveLength(1);
  const advisory = await reopened.fetch({
    kind: "github_advisory",
    owner: "example",
    repository: "decoder",
    advisoryId: "GHSA-2222-3333-4444",
  });
  expect(
    await reopened.read({
      sourceId: advisory["sourceId"],
      startLine: 2,
      endLine: 2,
    }),
  ).toMatchObject({
    text: "second\n",
    url: "https://github.com/example/decoder/security/advisories/GHSA-2222-3333-4444",
  });
});

test("reads a historical Git tree without following later worktree changes or using the network", async () => {
  await using repo = await scopedTemporaryDirectory("dependency-checkout-");
  const path = process.platform === "win32" ? "decoder.js" : "aux.js";
  initGitFixture(repo.path, { [path]: "export const safe = false;\n" });
  const commit = git(repo.path, "rev-parse", "HEAD");
  const blob = git(repo.path, "rev-parse", `HEAD:${path}`);
  await writeFile(join(repo.path, path), "export const safe = true;\n");
  git(repo.path, "commit", "-qam", "Updated source");
  const current = git(repo.path, "rev-parse", "HEAD");
  const tools = sourceTools({
    store: attemptStore(),
    repository: repo.path,
    async fetcher() {
      throw new Error("Unexpected remote request");
    },
    recordExcerpt: () => "historical-receipt",
  });
  const request = { kind: "git", commit, path };
  if (process.platform === "win32")
    await expect(tools.fetch({ ...request, path: "aux.js" })).rejects.toThrow(
      /scan-relative/,
    );
  const { sourceId } = await tools.fetch(request);
  expect(
    await tools.read({ sourceId, startLine: 1, endLine: 1 }),
  ).toMatchObject({
    request,
    git: { blob },
    text: "export const safe = false;\n",
    receiptId: "historical-receipt",
  });
  expect(git(repo.path, "rev-parse", "HEAD")).toBe(current);
});
