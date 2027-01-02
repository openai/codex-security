import { writeFile } from "node:fs/promises";
import { join } from "node:path";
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
  files: Record<string, string>,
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

/** Simulate a mounted checkout, both with Git's -C and with a child cwd. */
export async function otherOwnerGit(directory: string, repository: string) {
  const path = join(directory, "git");
  const quote = (text: string) => "'" + text.replaceAll("'", "'\\''") + "'";
  await writeFile(
    path,
    `#!/bin/sh
export GIT_CONFIG_NOSYSTEM=1
repo=${quote(repository)}
[ "$(pwd -P)" = "$repo" ] && export GIT_TEST_ASSUME_DIFFERENT_OWNER=1
for arg do
  [ "$arg" = "$repo" ] && export GIT_TEST_ASSUME_DIFFERENT_OWNER=1
done
# Neither role Git nor the workbench should inherit unrelated caller settings.
if [ "$1" = --no-replace-objects ] || [ "$GIT_OPTIONAL_LOCKS" = 0 ]; then
  for value in "$GIT_CONFIG_VALUE_0" "$GIT_CONFIG_VALUE_1" "$GIT_CONFIG_VALUE_2" "$@"; do
    case "$value" in synthetic-header|/unrelated|safe.directory=/unrelated|'*'|safe.directory='*') exit 42 ;; esac
  done
fi
exec ${quote(Bun.which("git")!)} "$@"
`,
    { mode: 0o755 },
  );
  return path;
}
