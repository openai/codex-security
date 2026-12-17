import { afterEach, expect, test } from "bun:test";
import { stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import {
  resolvePluginPython,
  PluginPythonUnavailableError,
} from "../src/index.js";
import { nodeCommand } from "./support/shell.js";
import { createTemporaryDirectories } from "./support/temporary-directories.js";

const directories = createTemporaryDirectories(true);
afterEach(directories.cleanup);

test("legacy interpreter lookup requires an explicit selection", async () => {
  const environment = { PATH: process.env["PATH"] };
  await expect(resolvePluginPython({ environment })).rejects.toBeInstanceOf(
    PluginPythonUnavailableError,
  );
  const configuredPath = nodeCommand().command;
  expect(await resolvePluginPython({ configuredPath, environment })).toBe(
    configuredPath,
  );
});

test.skipIf(process.platform === "win32")(
  "legacy lookup protects the checkout and never runs the selected file",
  async () => {
    const root = await directories.create("codex-security-lookup-");
    const path = join(root, "custom");
    await writeFile(path, '#!/bin/sh\nprintf called > "$0.called"\n', {
      mode: 0o700,
    });
    const environment = { PYTHON: "custom", PATH: root };
    await expect(
      resolvePluginPython({ environment, protectedRoot: root }),
    ).rejects.toBeInstanceOf(PluginPythonUnavailableError);
    await expect(
      resolvePluginPython({ configuredPath: path, protectedRoot: root }),
    ).rejects.toBeInstanceOf(PluginPythonUnavailableError);
    await expect(
      resolvePluginPython({ environment, allowPathLookup: false }),
    ).rejects.toBeInstanceOf(PluginPythonUnavailableError);
    expect(await resolvePluginPython({ environment })).toBe(path);
    await expect(stat(path + ".called")).rejects.toMatchObject({
      code: "ENOENT",
    });
  },
);
