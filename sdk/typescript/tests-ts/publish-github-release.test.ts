import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, expect, test } from "bun:test";
import { publishGitHubRelease } from "../scripts/publish-github-release.mjs";
import { createTemporaryDirectoriesSync } from "./support/temporary-directories.js";

const directories = createTemporaryDirectoriesSync(true);
afterEach(directories.cleanup);

function publishFixture(hasReviewedNotes: boolean) {
  const workspace = directories.create("publish-release-fixture-");
  const sha = "a".repeat(40);
  const env = {
    GITHUB_REPOSITORY: "example/tool",
    RELEASE_TAG: "npm-v1.2.3",
    RELEASE_VERSION: "1.2.3",
    RELEASE_SHA: sha,
    RELEASE_ARCHIVE: join(workspace, "release.tgz"),
  };
  const notesPath = ".github/release-notes.md";
  const writes: string[][] = [];
  const run = (command: string, args: string[]) => {
    if (command === "npm" && args[0] === "view") {
      return { status: 0, stdout: '["1.2.3"]' };
    }
    if (command === "git") {
      if (args[0] === "ls-tree") {
        return {
          status: 0,
          stdout: hasReviewedNotes ? `100644 blob ${sha}\t${notesPath}\n` : "",
        };
      }
      if (args[0] === "show") return { status: 128, stdout: "" };
      return { status: 1, stdout: "" };
    }
    if (command === "gh") {
      if (args.includes("repos/example/tool/releases?per_page=100")) {
        return { status: 0, stdout: "" };
      }
      if (args.includes("repos/example/tool/releases/tags/npm-v1.2.3")) {
        return {
          status: 1,
          stdout: 'HTTP/2 404\r\n\r\n{"status":404}',
        };
      }
      if (args.includes("repos/example/tool/git/ref/tags/npm-v1.2.3")) {
        return {
          status: 0,
          stdout: `HTTP/2 200\r\n\r\n${JSON.stringify({
            object: { type: "commit", sha },
          })}`,
        };
      }
      if (args.includes("repos/example/tool/releases/generate-notes")) {
        return { status: 0, stdout: '{"body":"Generated changes."}' };
      }
      if (args[0] === "release" && args[1] === "create") {
        writes.push(args);
        return { status: 0, stdout: "" };
      }
    }
    throw new Error(
      `Unexpected release fixture call: ${command} ${args.join(" ")}`,
    );
  };
  return {
    publish: () => publishGitHubRelease(env, workspace, run),
    workspace,
    writes,
  };
}

test("refuses to publish generated-only notes when the reviewed blob could not be read", () => {
  const fixture = publishFixture(true);
  expect(fixture.publish).toThrow("Unable to read reviewed release notes");
  expect(fixture.writes).toEqual([]);
});

test("retains generated-only notes for commits that never contained a reviewed summary", () => {
  const fixture = publishFixture(false);
  fixture.publish();
  expect(fixture.writes).toHaveLength(1);
  expect(
    readFileSync(join(fixture.workspace, "published-notes.md"), "utf8"),
  ).toBe("Generated changes.");
});
