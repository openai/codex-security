import { readFile, stat } from "node:fs/promises";
import * as os from "node:os";
import { dirname, isAbsolute, relative } from "node:path";
import { expect, spyOn, test } from "bun:test";
import { MAX_CODEX_INPUT_CHARACTERS } from "../src/codex-prompt.js";
import { prepareFindingPrompt } from "../src/finding-prompt.js";

test("keeps the exact Unicode-character limit inline, including prompt overhead", async () => {
  const finding = "🦞".repeat(MAX_CODEX_INPUT_CHARACTERS - 2);
  await using prepared = await prepareFindingPrompt(
    finding,
    (data) => `[${data}]`,
  );
  expect(prepared.prompt).toBe(`[${finding}]`);
});

test("oversized evidence stays private and complete until disposal", async () => {
  const finding = JSON.stringify({
    evidence: "x".repeat(MAX_CODEX_INPUT_CHARACTERS),
    tail: "🦞",
  });
  const temporaryRoot = relative(process.cwd(), os.tmpdir()) || ".";
  using _temporary = spyOn(os, "tmpdir").mockReturnValue(temporaryRoot);
  let path: string;
  {
    await using prepared = await prepareFindingPrompt(
      finding,
      (data) => `Finding:\n${data}`,
    );
    expect(prepared.prompt.length).toBeLessThan(MAX_CODEX_INPUT_CHARACTERS);
    path = JSON.parse(prepared.prompt.match(/^".*finding\.json"$/m)![0]);
    expect(isAbsolute(path)).toBe(true);
    expect(await readFile(path, "utf8")).toBe(finding);
    if (process.platform !== "win32") {
      expect((await stat(path)).mode & 0o777).toBe(0o600);
      expect((await stat(dirname(path))).mode & 0o777).toBe(0o700);
    }
  }
  await expect(stat(dirname(path))).rejects.toMatchObject({ code: "ENOENT" });
});
