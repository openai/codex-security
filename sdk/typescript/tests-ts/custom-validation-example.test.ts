import { existsSync } from "node:fs";
import {
  copyFile,
  link,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "bun:test";
import { runCommand } from "./support/shell.js";

test.each([
  ["regular file", "app.mts"],
  ["symlink", "app.mts"],
  ["symlink", "validate.mts"],
  ["hard link", "app.mts"],
  ["dangling symlink", "validate.mts"],
  ["directory", "app.mts"],
] as const)("demo staging with a %s at %s", async (kind, name) => {
  const root = await mkdtemp(join(tmpdir(), "demo-staging-"));
  const example = join(root, "examples", "custom-validation");
  const sdk = join(root, "sdk", "typescript");
  const tmp = join(root, "tmp");
  const originals = new URL(
    "../../../examples/custom-validation/",
    import.meta.url,
  );
  const inputs = ["app.mts", "validate.mts"];
  try {
    await mkdir(example, { recursive: true });
    await mkdir(sdk, { recursive: true });
    await mkdir(tmp);
    for (const file of ["run.mjs", ...inputs])
      await copyFile(new URL(file, originals), join(example, file));
    await writeFile(
      join(sdk, "package.json"),
      JSON.stringify({ scripts: { "build:examples": "node build.mjs" } }),
    );
    await writeFile(
      join(sdk, "build.mjs"),
      'console.log("build started"); process.exit(1);',
    );

    const selected = join(example, name);
    const outside = join(root, "outside.mts");
    if (kind !== "regular file") {
      await rm(selected);
      if (kind !== "dangling symlink")
        await writeFile(outside, "outside marker");
      if (kind === "directory") await mkdir(selected);
      else if (kind === "hard link") await link(outside, selected);
      else await symlink(outside, selected, "file");
    }

    const result = await runCommand("node", [join(example, "run.mjs")], {
      env: { ...process.env, TMPDIR: tmp, TMP: tmp, TEMP: tmp },
    });
    expect(result.status, result.stderr).toBe(1);
    const buildStarted = result.stdout.includes("build started");
    const targets = (await readdir(tmp)).map((dir) => join(tmp, dir, "target"));
    if (kind === "regular file") {
      expect(buildStarted, result.stderr).toBe(true);
      expect(targets).toHaveLength(1);
      for (const file of inputs)
        expect(await readFile(join(targets[0]!, file))).toEqual(
          await readFile(new URL(file, originals)),
        );
    } else {
      const staged = targets
        .map((target) => join(target, name))
        .filter(existsSync);
      expect({
        buildStarted,
        staged: await Promise.all(staged.map((path) => readFile(path, "utf8"))),
      }).toEqual({ buildStarted: false, staged: [] });
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("compiled validation example distinguishes vulnerable and repaired ownership checks", async () => {
  const source = await mkdtemp(join(tmpdir(), "custom-validation-example-"));
  const output = await mkdtemp(join(tmpdir(), "custom-validation-proof-"));
  const packageRoot = fileURLToPath(new URL("..", import.meta.url));
  try {
    const build = await runCommand(
      "node",
      ["--run", "build:examples", "--", "--outDir", source],
      { cwd: packageRoot, timeout: 30_000 },
    );
    expect(build.status, build.stdout + build.stderr).toBe(0);
    for (const mode of ["vulnerable", "repaired"] as const) {
      const proofPath = join(output, "artifacts", `${mode}-http-proof.json`);
      const result = await runCommand(
        "node",
        [
          join(source, "validate.mjs"),
          "--output",
          proofPath,
          ...(mode === "repaired" ? ["--mode", mode] : []),
        ],
        { timeout: 30_000 },
      );
      // A server left listening would prevent this process from exiting normally.
      expect(result.status, result.stderr).toBe(0);
      expect(result.stderr).toBe("");
      const proof = JSON.parse(result.stdout);
      expect(JSON.parse(await readFile(proofPath, "utf8"))).toEqual(proof);
      const targetInvoice = {
        status: 200,
        body: { id: "1002", owner: "bob", amount: 80 },
      };
      expect(proof).toEqual({
        mode,
        anonymous: { status: 401, body: { error: "unauthorized" } },
        own_invoice: {
          status: 200,
          body: { id: "1001", owner: "alice", amount: 25 },
        },
        target_owner_invoice: targetInvoice,
        other_invoice:
          mode === "vulnerable"
            ? targetInvoice
            : { status: 403, body: { error: "forbidden" } },
        cross_account_read: mode === "vulnerable",
        server_stopped: true,
      });
    }
  } finally {
    await Promise.all([
      rm(source, { recursive: true, force: true }),
      rm(output, { recursive: true, force: true }),
    ]);
  }
});
