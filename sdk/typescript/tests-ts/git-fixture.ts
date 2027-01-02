import { hash } from "node:crypto";
import {
  fixtureGit,
  gitFixtureEnv,
} from "../../../plugins/codex-security/mcp-app/tests/support/git-fixture.mjs";
import { writeSource } from "./support/shell.js";

export { gitFixtureEnv };

export function git(repository: string, ...args: string[]): string {
  return fixtureGit(repository, args);
}

export function initGitFixture(
  repository: string,
  files: Record<string, string | Buffer>,
): void {
  for (const [path, content] of Object.entries(files))
    writeSource(repository, path, content);
  git(repository, "init", "-q");
  git(repository, "-c", "core.autocrlf=false", "add", ".");
  git(repository, "commit", "-qm", "fixture");
}

// Commit the pointers before enabling LFS so the fixture needs no git-lfs.
export function trackLfsPointers(
  repository: string,
  attributes = ".gitattributes",
) {
  const data = Buffer.alloc(150000, 9);
  const pointer = `version https://git-lfs.github.com/spec/v1\noid sha256:${hash("sha256", data)}\nsize ${data.length}\n`;
  writeSource(repository, "asset.bin", pointer);
  writeSource(repository, "crlf.bin", pointer.replaceAll("\n", "\r\n"));
  writeSource(repository, "trimmed.bin", pointer.trimEnd());
  git(repository, "-c", "core.autocrlf=false", "add", "*.bin");
  writeSource(repository, attributes, "*.bin filter=lfs -text\n");
  if (attributes === ".gitattributes") git(repository, "add", attributes);
  git(repository, "commit", "-qm", "Track pointers");
  git(repository, "config", "filter.lfs.clean", "git-lfs clean -- %f");
  git(
    repository,
    "config",
    "filter.lfs.process",
    "git-lfs filter-process --skip",
  );
  git(repository, "config", "filter.lfs.required", "true");
  return data;
}
