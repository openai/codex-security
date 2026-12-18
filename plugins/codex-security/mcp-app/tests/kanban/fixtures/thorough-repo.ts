import { execFileSync } from "node:child_process";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { devNull } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import {
  openLocalBoard,
  type BoardConnection,
} from "../../../src/kanban/index.ts";
import { inventory } from "../../../src/kanban/thorough/inventory.ts";
import { temporaryDirectory } from "../../support/temporary-directories.ts";

export const notes =
  "// bounds\r\nexport const read = (notes, id) => notes[id];";

export async function thoroughRepo(
  t: TestContext,
  files: Record<string, string> = { "notes.js": notes },
  format = "sha1",
) {
  const root = await temporaryDirectory("thorough-test-", true),
    repo = join(root, "repo"),
    dataDir = join(root, "board");
  await mkdir(repo);
  let c: BoardConnection | undefined = openLocalBoard({ dataDir });
  t.after(async () => {
    c?.close();
    await rm(root, { recursive: true, force: true });
  });
  const git = (args: string[], input?: string | Buffer) =>
    execFileSync(
      "git",
      [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.hooksPath=" + devNull,
        "-c",
        "core.autocrlf=false",
        ...args,
      ],
      {
        cwd: repo,
        input,
        windowsHide: true,
        env: {
          ...process.env,
          GIT_CONFIG_GLOBAL: devNull,
          GIT_CONFIG_NOSYSTEM: "1",
        },
      },
    )
      .toString()
      .trim();
  git(["init", "-q", "--object-format=" + format]);
  for (const [name, body] of Object.entries(files))
    await writeFile(join(repo, name), body);
  git(["add", "."]);
  git(["commit", "-qm", "Synthetic source", "--allow-empty"]);
  const commit = git(["rev-parse", "HEAD"]);
  const snapshot = async (
    opts: Partial<Parameters<typeof inventory>[0]> = {},
  ) => {
    const inv = await inventory({ repo, commit, ...opts });
    t.after(() => inv.dispose());
    return inv;
  };
  return {
    root,
    repo,
    commit,
    git,
    snapshot,
    get c() {
      return c!;
    },
    restart() {
      c?.close();
      c = undefined;
      c = openLocalBoard({ dataDir });
    },
  };
}
