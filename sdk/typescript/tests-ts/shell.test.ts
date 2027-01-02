import { join } from "node:path";
import { expect, test } from "bun:test";
import { bashCommand, writeSource } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("resolves Bash within the selected Git installation", async () => {
  await using fixture = await scopedTemporaryDirectory("git-bash-layout-");
  const root = join(fixture.path, "Git");
  const shell = join("bin", "bash.exe");
  const gitIn = (directory: string) => join(root, directory, "git.exe");
  writeSource(fixture.path, shell, "");
  expect(bashCommand(null)).toBe("bash");
  expect(bashCommand(gitIn("cmd"))).toBe("bash");
  expect(bashCommand(gitIn(join("mingw64", "bin")))).toBe("bash");

  writeSource(root, shell, "");
  for (const directory of [
    "cmd",
    "bin",
    "mingw32/bin",
    "mingw64/bin",
    "ucrt64/bin",
    "clangarm64/bin",
  ]) {
    expect(bashCommand(gitIn(directory))).toBe(join(root, shell));
  }
  const nested = join("mingw64", shell);
  writeSource(root, nested, "");
  expect(bashCommand(gitIn("mingw64/bin"))).toBe(join(root, nested));
  expect(bashCommand(gitIn("unrelated/bin"))).toBe("bash");
});
