import { expect, spyOn, test } from "bun:test";
import { link, mkdir, readdir, unlink } from "node:fs/promises";
import { join } from "node:path";
import * as runtime from "../src/runtime.js";
import { windowsSandbox } from "../src/windows-sandbox.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test.skipIf(process.platform !== "win32")(
  "Windows sandbox clients share setup and retain their own credential masks until last close",
  async () => {
    await using tmp = await scopedTemporaryDirectory("windows-exec-");
    const home = join(tmp.path, "client");
    const root = join(tmp.path, "private");
    const active = join(root, "windows-denials");
    const path = join(home, "environments.toml");
    await mkdir(home);
    await mkdir(active, { recursive: true });
    const settings = "include_local = true";
    await Bun.write(path, settings);
    using probe = spyOn(runtime, "runCodexCommand").mockResolvedValue({
      success: true,
      exitCode: 0,
      stdout: "",
      stderr: "",
    });
    const start = () =>
      windowsSandbox(
        runtime.resolveCodexCommand({}),
        { sandbox: "elevated" },
        home,
        root,
        [],
        [home, root],
      );
    expect(await start()).toBeUndefined();
    expect(await Bun.file(path).text()).toEqual(settings);
    expect(probe).not.toHaveBeenCalled();
    await unlink(path);
    const first = await start();
    expect(first).toBeDefined();
    const second = await start();
    expect(second).toBeDefined();
    expect(probe).toHaveBeenCalledTimes(1);
    expect(await readdir(active)).toHaveLength(2);
    await first![Symbol.asyncDispose]();
    expect(await readdir(active)).toHaveLength(1);
    const generated = await Bun.file(path).text();
    expect(generated).toContain("exec-server");
    await second![Symbol.asyncDispose]();
    expect(await readdir(active)).toEqual([]);
    expect(await readdir(home)).toEqual([]);

    // A terminated client can leave its mask directory and config links behind.
    const child = Bun.spawn([process.execPath, "-e", "process.exit(0)"]);
    await child.exited;
    const stale =
      "codex-security-executor-" + child.pid + "-" + crypto.randomUUID();
    await mkdir(join(active, stale));
    await Bun.write(path, generated + "# previous installation");
    await link(path, join(home, stale + ".toml"));
    const failure = {
      success: false,
      exitCode: 1,
      stdout: "",
      stderr: "windows sandbox failed: CreateProcessWithLogonW failed: 1326",
    };
    probe.mockResolvedValueOnce(failure).mockResolvedValueOnce(failure);
    const next = await start();
    expect(probe).toHaveBeenCalledTimes(4);
    await Bun.write(path, generated + "# another install");
    await expect(start()).rejects.toThrow(
      "different Codex Security installation",
    );
    expect(await readdir(active)).toHaveLength(1);
    await unlink(path);
    await Bun.write(path, settings);
    await next![Symbol.asyncDispose]();
    expect(await Bun.file(path).text()).toBe(settings);
    await unlink(path);
    probe
      .mockResolvedValueOnce(failure)
      .mockResolvedValueOnce(failure)
      .mockResolvedValueOnce(failure);
    await expect(start()).rejects.toThrow("1326");
    expect(probe).toHaveBeenCalledTimes(7);
    probe.mockResolvedValueOnce({ ...failure, stderr: "access denied" });
    await expect(start()).rejects.toThrow("access denied");
    expect(probe).toHaveBeenCalledTimes(8);
    expect(await readdir(active)).toEqual([]);
    expect(await readdir(home)).toEqual([]);
  },
  60_000,
);
