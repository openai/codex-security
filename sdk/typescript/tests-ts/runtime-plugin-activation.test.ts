import { afterEach, expect, spyOn, test } from "bun:test";
import * as processes from "node:child_process";
import { once } from "node:events";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import * as files from "node:fs/promises";
import {
  cp,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { text } from "node:stream/consumers";
import * as timers from "node:timers/promises";
import { resolveBundledCodexExecutable } from "../src/codex-sdk-environment.js";
import { bootstrapPlugin } from "../src/runtime.js";
import { nodeCommand } from "./support/shell.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach);
const testWindows = test.skipIf(process.platform !== "win32");
const migration = join(".codex-plugin", "migrated-command-skills");
const sample = "source-command-sample";
const command = "---\ndescription: local test\n---\nReview a local file.";
const denied =
  "Error: failed to activate updated plugin cache entry: Access is denied. (os error 5)";
const restoreError = "failed to restore previous cache entry";
const bundled = resolveBundledCodexExecutable();
type Source = "plain" | "stale" | "uppercase" | "removed";

async function fixture(source: Source = "stale") {
  const root = await temporaryDirectory();
  const home = join(root, "home");
  const selected = join(root, "plugin");
  const manifest = join(selected, ".codex-plugin", "plugin.json");
  await mkdir(dirname(manifest), { recursive: true });
  await writeFile(
    manifest,
    JSON.stringify({ name: "codex-security", version: "1.2.3" }),
  );
  await writeFile(join(selected, "marker.txt"), "selected");
  if (source !== "removed") {
    await mkdir(join(selected, "commands"));
    await writeFile(join(selected, "commands", "sample.md"), command);
  }
  const old = join(
    selected,
    source === "uppercase"
      ? join(".codex-plugin", "MIGRATED-COMMAND-SKILLS")
      : migration,
    "retired",
    "SKILL.md",
  );
  if (source !== "plain") {
    await mkdir(dirname(old), { recursive: true });
    await writeFile(old, "retired");
  }
  const install = (signal?: AbortSignal, executable = bundled) =>
    bootstrapPlugin(home, selected, {
      codexCommand: { command: executable },
      signal,
    });
  const { marketplaceRoot, installedRoot } = await install();
  const generated = join(installedRoot, migration);
  return {
    install,
    selected,
    home,
    old,
    marketplaceRoot,
    installedRoot,
    generated,
    skill: join(generated, sample, "SKILL.md"),
    record: join(marketplaceRoot, "installed-plugin.json"),
    staged: join(marketplaceRoot, "plugins", "codex-security"),
  };
}

test("repairs marketplace metadata while workers keep their original installation", async () => {
  const f = await fixture("plain");
  const manifest = join(
    f.marketplaceRoot,
    ".agents",
    "plugins",
    "marketplace.json",
  );
  const original = await readFile(manifest);
  const worker = processes.spawn(
    nodeCommand().command,
    [
      "--eval",
      'process.stdin.once("data", () => process.stdout.write(require("node:fs").readFileSync("marker.txt")))',
    ],
    { cwd: f.installedRoot, windowsHide: true },
  );
  const closed = once(worker, "close");
  try {
    const output = text(worker.stdout);
    await once(worker, "spawn");
    await writeFile(manifest, "{");
    const publish = files.rename;
    const refused = Object.assign(new Error("failed to publish"), {
      code: "EPERM",
    });
    {
      let repairMissing = false;
      let otherPublisher: Promise<unknown> | undefined;
      using _rename = spyOn(files, "rename").mockImplementation(
        async (from, to) => {
          if (String(to) !== manifest || otherPublisher)
            return publish(from, to);
          if (repairMissing) {
            // A competing installer publishes while this writer holds its temporary file.
            otherPublisher = f.install();
            await otherPublisher;
          }
          throw refused;
        },
      );
      await expect(f.install()).rejects.toBe(refused);
      expect(await readFile(manifest, "utf8")).toBe("{");
      expect(await readdir(dirname(manifest))).toEqual(["marketplace.json"]);
      await rm(manifest);
      repairMissing = true;
      await f.install();
      expect(otherPublisher).toBeDefined();
    }
    expect(await readFile(manifest)).toEqual(original);
    await f.install();
    worker.stdin.end("read");
    expect(await output).toBe("selected");
  } finally {
    worker.kill();
    await closed;
  }
});

test("only the bundled installer trusts its own regenerated command skills", async () => {
  const f = await fixture();
  {
    using _unexpected = inject([]);
    await f.install();
  }
  {
    using _caller = inject([{ stderr: "caller installer ran" }]);
    await expect(f.install(undefined, nodeCommand().command)).rejects.toThrow(
      "caller installer ran",
    );
  }
  await writeFile(f.old, "selected source changed");
  await f.install();
  expect(
    await readFile(join(f.staged, migration, "retired", "SKILL.md"), "utf8"),
  ).toBe("selected source changed");
  expect(await readdir(f.generated)).toEqual([sample]);
});

test("repairs a corrupt receipt and registration independently", async () => {
  const f = await fixture();
  const receipt = JSON.parse(await readFile(f.record, "utf8"));
  await writeFile(f.record, "{");
  await f.install();
  expect(JSON.parse(await readFile(f.record, "utf8"))).toEqual(receipt);

  const config = join(f.home, "config.toml");
  const original = await readFile(config, "utf8");
  const disabled = original.replace("enabled = true", "enabled = false");
  expect(disabled).not.toBe(original);
  for (const value of [
    disabled,
    '[plugins."codex-security@codex-security-sdk"]\nenabled = true\n',
  ]) {
    await writeFile(config, value);
    await f.install();
    const restored = Bun.TOML.parse(await readFile(config, "utf8"));
    expect(restored).toMatchObject({
      plugins: { "codex-security@codex-security-sdk": { enabled: true } },
      marketplaces: {
        "codex-security-sdk": {
          source_type: "local",
          source: expect.any(String),
        },
      },
    });
    using _unexpected = inject([]);
    await f.install();
  }
});

test("refreshes same-version contents after a source rename and after damage in each cache", async () => {
  const f = await fixture();
  await rename(join(f.selected, "marker.txt"), join(f.selected, "renamed"));
  await f.install();
  const installed = join(f.installedRoot, "renamed");
  expect(await readFile(installed, "utf8")).toBe("selected");
  await expect(
    readFile(join(f.installedRoot, "marker.txt")),
  ).rejects.toHaveProperty("code", "ENOENT");
  const stale = join(f.staged, "foreign");
  await writeFile(stale, "stale");
  await f.install();
  await expect(readFile(stale)).rejects.toHaveProperty("code", "ENOENT");
  await writeFile(installed, "tampered");
  await f.install();
  expect(await readFile(installed, "utf8")).toBe("selected");
});

test("reuse checks both generated skill contents and the selection", async () => {
  const f = await fixture();
  const expected = await readFile(f.skill, "utf8");
  expect(expected).toContain("Review a local file.");
  await writeFile(f.skill, expected.replace("local", "other"));
  await f.install();
  expect(await readFile(f.skill, "utf8")).toBe(expected);
  await rename(dirname(f.skill), join(f.generated, "renamed"));
  await f.install();
  expect(await readdir(f.generated)).toEqual([sample]);

  const foreign = join(f.installedRoot, "skills", "unexpected");
  await mkdir(foreign, { recursive: true });
  await writeFile(join(foreign, "SKILL.md"), "unselected");
  await f.install();
  await expect(readdir(foreign)).rejects.toHaveProperty("code", "ENOENT");
});

test("runtime files may accompany an exact source migration but unselected skill files require repair", async () => {
  const f = await fixture("plain");
  await cp(f.generated, join(f.selected, migration), { recursive: true });
  await f.install();
  const cache = join(f.installedRoot, "scripts", "__pycache__", "helper.pyc");
  await mkdir(dirname(cache), { recursive: true });
  await writeFile(cache, "runtime");
  await f.install();
  expect(await readFile(cache, "utf8")).toBe("runtime");
  const extra = join(dirname(f.skill), "reference.md");
  await writeFile(extra, "unselected instructions");
  await f.install();
  await expect(readFile(extra)).rejects.toHaveProperty("code", "ENOENT");
  await rm(f.generated, { recursive: true });
  await f.install();
  expect(await readFile(f.skill, "utf8")).toContain("Review a local file.");
});

test("removes an unexpected generated directory when the command has been retired", async () => {
  const f = await fixture("removed");
  await mkdir(f.generated);
  await f.install();
  await expect(readdir(f.generated)).rejects.toHaveProperty("code", "ENOENT");
});

test.each(["root", "nested"])(
  "replaces a %s link even if the target has valid skill bytes",
  async (depth) => {
    const f = await fixture();
    const path = depth === "root" ? f.generated : dirname(f.skill);
    const outside = join(f.home, "outside");
    const file =
      depth === "root"
        ? join(outside, sample, "SKILL.md")
        : join(outside, "SKILL.md");
    await rename(path, outside);
    const expected = await readFile(file);
    await symlink(outside, path, "junction");
    await f.install();
    expect((await files.lstat(path)).isDirectory()).toBe(true);
    expect(await readFile(file)).toEqual(expected);
  },
);

test("canceling a generated skill read preserves the receipt and caller reason", async () => {
  const f = await fixture();
  const receipt = await readFile(f.record);
  const controller = new AbortController();
  const reason = new Error("canceled reading generated skill");
  const open = files.open;
  using _opening = spyOn(files, "open").mockImplementation(async (...args) => {
    const handle = await open(...args);
    if (String(args[0]) === f.skill) controller.abort(reason);
    return handle;
  });
  await expect(f.install(controller.signal)).rejects.toBe(reason);
  expect(await readFile(f.record)).toEqual(receipt);
});

test("checks the generated output and selected files in the same installation", async () => {
  const f = await fixture();
  const previous = join(f.home, "previous");
  const original = files.realpath;
  let replaced = false;
  using _resolve = spyOn(files, "realpath").mockImplementation((async (
    ...args: Parameters<typeof original>
  ) => {
    if (!replaced && args[0] === f.installedRoot) {
      replaced = true;
      await rename(f.installedRoot, previous);
      await cp(previous, f.installedRoot, { recursive: true });
      await writeFile(join(f.installedRoot, "marker.txt"), "other selection");
    }
    return original(...args);
  }) as typeof original);
  await f.install();
  expect(replaced).toBe(true);
  expect(await readFile(join(f.installedRoot, "marker.txt"), "utf8")).toBe(
    "selected",
  );
});

async function staleInstall(source?: Source) {
  const f = await fixture(source);
  const previous = join(f.home, "previous");
  await rename(f.installedRoot, previous);
  await writeFile(join(previous, "marker.txt"), "previous");
  const receipt = JSON.stringify({ installedPath: previous, version: "1.2.3" });
  await writeFile(f.record, receipt);
  return { ...f, previous, receipt };
}

type Step = {
  stderr?: string;
  stdout?: string;
  exit?: number;
  after?: () => void;
};
const failure = { stderr: denied };
function inject(steps: Step[]) {
  const spawn = processes.spawn;
  return spyOn(processes, "spawn").mockImplementation(((
    executable: string,
    args: readonly string[],
    options: processes.SpawnOptions,
  ) => {
    if (args[0] !== "plugin" || args[1] !== "add")
      return spawn(executable, args, options);
    const step = steps.shift();
    if (!step) throw new Error("unexpected plugin install");
    // Fail at the CLI boundary, allowing successful attempts to run the bundled installer.
    const child =
      step.stderr || step.stdout
        ? spawn(
            nodeCommand().command,
            [
              "--eval",
              'const {stdout, stderr, exit} = JSON.parse(process.argv[1]); process.stdout.write(stdout ?? ""); process.stderr.write(stderr ?? ""); process.exitCode = exit ?? 1;',
              JSON.stringify(step),
            ],
            options,
          )
        : spawn(executable, args, options);
    if (step.after) child.once("close", step.after);
    return child;
  }) as typeof spawn);
}

testWindows(
  "retries the first plugin cache activation after a sharing violation",
  async () => {
    const steps = [{ stderr: denied.replace("updated ", "") }, {}];
    using _inject = inject(steps);
    const f = await fixture("plain");
    expect(steps).toHaveLength(0);
    expect(await readFile(join(f.installedRoot, "marker.txt"), "utf8")).toBe(
      "selected",
    );
  },
);

test("only Windows retries access denial after rollback", async () => {
  const f = await staleInstall("plain");
  using _inject = inject([failure, {}]);
  if (process.platform !== "win32") {
    await expect(f.install()).rejects.toThrow(denied);
    expect(await readFile(f.record, "utf8")).toBe(f.receipt);
    return;
  }
  await f.install();
  expect(await readFile(f.skill, "utf8")).toContain("Review a local file.");
  expect(JSON.parse(await readFile(f.record, "utf8")).installedPath).toBe(
    f.installedRoot,
  );
  await f.install();
});

testWindows.each(["uppercase", "removed"] as const)(
  "recovers %s command migrations with the bundled installer",
  async (source) => {
    const f = await staleInstall(source);
    using _inject = inject([failure, {}]);
    await f.install();
    expect(await readFile(f.old, "utf8")).toBe("retired");
    if (source === "removed")
      await expect(readdir(f.generated)).rejects.toHaveProperty(
        "code",
        "ENOENT",
      );
    else expect(await readdir(f.generated)).toEqual([sample]);
    await f.install();
  },
);

const localized = {
  stderr: denied.replace("Access is denied.", "Zugriff verweigert."),
};
const backup = denied.replace("activate updated", "back up");
const unrelated = "Error: could not enable the plugin";

testWindows.each([
  ["backup", [{ stderr: backup }], backup],
  ["failed rollback", [{ stderr: denied + "; " + restoreError }], restoreError],
  ["rollback cause", [{ stderr: denied + "\n" + restoreError }], restoreError],
  ["stdout only", [{ stdout: denied }], denied],
  ["exit 2", [{ ...failure, exit: 2 }], denied],
  ["caller executable", [failure], denied],
  ["other error", [{ stderr: unrelated }], unrelated],
  ["persistent denial", [localized, failure], localized.stderr],
  ["different retry failure", [failure, { stderr: unrelated }], unrelated],
] as const)(
  "%s preserves the previous installation and receipt",
  async (scenario, plan, message) => {
    const f = await staleInstall();
    const steps = [...plan];
    using _inject = inject(steps);
    const executable =
      scenario === "caller executable" ? nodeCommand().command : bundled;
    await expect(f.install(undefined, executable)).rejects.toThrow(message);
    expect(steps).toHaveLength(0);
    expect(await readFile(join(f.previous, "marker.txt"), "utf8")).toBe(
      "previous",
    );
    expect(await readFile(f.record, "utf8")).toBe(f.receipt);
  },
);

testWindows("rejects a replaced marketplace before retry", async () => {
  const f = await staleInstall();
  using _inject = inject([
    {
      ...failure,
      after: () => writeFileSync(join(f.staged, "marker.txt"), "changed"),
    },
  ]);
  await expect(f.install()).rejects.toThrow(
    "changed before the native installation could be retried",
  );
  expect(await readFile(f.record, "utf8")).toBe(f.receipt);
});

testWindows.each([
  "changed bytes",
  "extra marketplace skill",
  "extra installed skill",
  "replaced directory",
] as const)("refuses %s after retry", async (damage) => {
  const f = await staleInstall("plain");
  const after = () => {
    if (damage === "changed bytes") {
      writeFileSync(join(f.installedRoot, "marker.txt"), "previous");
    } else if (damage === "replaced directory") {
      rmSync(f.generated, { recursive: true });
      writeFileSync(f.generated, "not a directory");
    } else {
      const root =
        damage === "extra marketplace skill" ? f.staged : f.installedRoot;
      const path = join(root, "skills", "extra");
      mkdirSync(path, { recursive: true });
      writeFileSync(join(path, "SKILL.md"), "foreign");
    }
  };
  using _inject = inject([failure, { after }]);
  await expect(f.install()).rejects.toThrow("selected plugin contents");
  expect(await readFile(f.record, "utf8")).toBe(f.receipt);
});

testWindows(
  "canceling the native retry preserves the caller reason",
  async () => {
    const f = await staleInstall();
    const controller = new AbortController();
    const reason = new Error("canceled recovery");
    using _inject = inject([failure]);
    const delay = timers.setTimeout;
    using _delay = spyOn(timers, "setTimeout").mockImplementation((...args) => {
      if (args[2]?.signal === controller.signal) controller.abort(reason);
      return delay(...args);
    });
    await expect(f.install(controller.signal)).rejects.toBe(reason);
    expect(await readFile(f.record, "utf8")).toBe(f.receipt);
  },
);
