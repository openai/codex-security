import * as fs from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, test } from "bun:test";
import { runCommand } from "./support/shell.js";
import { useTestDirectory } from "./support/temporary-directories.js";

const temporaryDirectory = useTestDirectory(afterEach, "custom-validation-");

test.each([
  ["regular file", "app.mts"],
  ["invalid UTF-8", "validate.mts"],
  ["symlink", "app.mts"],
  ["symlink", "validate.mts"],
  ["hard link", "app.mts"],
  ["dangling symlink", "validate.mts"],
  ["directory", "app.mts"],
] as const)("demo staging with %s at %s", async (kind, name) => {
  const root = await temporaryDirectory();
  const example = join(root, "examples", "custom-validation");
  const bin = join(root, "sdk", "typescript", "bin");
  const tmp = await temporaryDirectory();
  const originals = new URL(
    "../../../examples/custom-validation/",
    import.meta.url,
  );
  const inputs = ["app.mts", "validate.mts"];
  await fs.mkdir(example, { recursive: true });
  await fs.mkdir(bin, { recursive: true });
  for (const file of ["run.mjs", ...inputs])
    await fs.copyFile(new URL(file, originals), join(example, file));
  await fs.writeFile(
    join(bin, "codex-security.mjs"),
    'console.log("scan started")',
  );
  await fs.writeFile(join(example, "extra.mts"), "invalid TypeScript");

  const selected = join(example, name);
  const outside = join(root, "outside.mts");
  if (kind === "invalid UTF-8")
    await fs.appendFile(selected, Buffer.from("//\xff", "latin1"));
  else if (kind !== "regular file") {
    await fs.rm(selected);
    if (kind !== "dangling symlink")
      await fs.writeFile(outside, "outside marker");
    if (kind === "directory") await fs.mkdir(selected);
    else if (kind === "hard link") await fs.link(outside, selected);
    else await fs.symlink(outside, selected, "file");
  }

  const result = await runCommand("node", [join(example, "run.mjs")], {
    env: { ...process.env, TMPDIR: tmp, TMP: tmp, TEMP: tmp },
  });
  const valid = kind === "regular file";
  expect(result.status, result.stderr).toBe(valid ? 0 : 1);
  expect(result.stdout.includes("scan started")).toBe(valid);
  const dirs = await fs.readdir(tmp);
  expect(dirs).toHaveLength(valid ? 1 : 0);
  if (!valid) {
    expect(result.stderr).toContain(
      kind === "invalid UTF-8"
        ? "ERR_ENCODING_INVALID_ENCODED_DATA"
        : "single-link example file",
    );
    return;
  }
  const target = join(tmp, dirs[0]!, "target");
  expect((await fs.readdir(target)).sort()).toEqual(
    [...inputs, "app.mjs", "validate.mjs"].sort(),
  );
  for (const file of inputs)
    expect(await fs.readFile(join(target, file))).toEqual(
      await fs.readFile(new URL(file, originals)),
    );
  await validateExample(target);
});

test("compiled validation example distinguishes vulnerable and repaired ownership checks", async () => {
  const source = await temporaryDirectory();
  const packageRoot = fileURLToPath(new URL("..", import.meta.url));
  const build = await runCommand(
    "node",
    ["--run", "build:examples", "--", "--outDir", source],
    { cwd: packageRoot, timeout: 30_000 },
  );
  expect(build.status, build.stdout + build.stderr).toBe(0);
  await validateExample(source);
});

async function validateExample(source: string) {
  const output = await temporaryDirectory();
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
    expect(JSON.parse(await fs.readFile(proofPath, "utf8"))).toEqual(proof);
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
}
