import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  runSmokeCommand as run,
  smokeEnvironment,
  verifyInstalledCli,
  verifyInstalledPackage,
  withInstalledConsumer,
} from "./smoke-published-package.mjs";

const args = process.argv.slice(2);
const audit = args[0] === "--audit";
if (audit) args.shift();
if (args.length < 1 || args.length > 2) {
  throw new Error(
    "Usage: node scripts/smoke-daybreak.mjs [--audit] [codex-security.tgz] daybreak.tgz",
  );
}
const daybreak = resolve(args.pop());
const { version, devDependencies } = JSON.parse(
  await readFile(new URL("../package.json", import.meta.url), "utf8"),
);
const install = ["--engine-strict", "--prefer-online", "--ignore-scripts"];

// The SDK consumer must compile without the original package installed.
await withInstalledConsumer(
  [
    ...install,
    daybreak,
    `typescript@${devDependencies.typescript}`,
    `@types/node@${devDependencies["@types/node"]}`,
  ],
  async (consumer, npm) => {
    await verifyInstalledPackage(
      consumer,
      await smokeEnvironment(consumer),
      version,
      true,
    );
    const scopedVersion = run(
      npm.command,
      [
        ...npm.args,
        "exec",
        "--offline",
        "--no",
        "--",
        "@openai/daybreak",
        "--version",
      ],
      { cwd: consumer, capture: true },
    );
    assert.equal(scopedVersion.trim(), version);
    const source = await readFile(
      new URL("./fixtures/package-consumer.ts", import.meta.url),
      "utf8",
    );
    await writeFile(
      join(consumer, "consumer.ts"),
      source.replaceAll("@openai/codex-security", "@openai/daybreak"),
    );
    run(
      process.execPath,
      [
        join(consumer, "node_modules", "typescript", "bin", "tsc"),
        "--strict",
        "--noEmit",
        "--target",
        "ES2022",
        "--lib",
        "ESNext",
        "--module",
        "NodeNext",
        "--types",
        "node",
        "consumer.ts",
      ],
      { cwd: consumer },
    );
  },
  { audit },
);

if (args.length) {
  await withInstalledConsumer(
    [...install, resolve(args[0]), daybreak],
    async (consumer) => {
      const environment = await smokeEnvironment(consumer);
      for (const bin of ["cs", "codex-security", "daybreak"]) {
        await verifyInstalledCli(consumer, environment, bin, version);
      }
      run(
        process.execPath,
        [
          "--input-type=module",
          "--eval",
          `
          import assert from "node:assert/strict";
          for (const pkg of ["@openai/codex-security", "@openai/daybreak"]) {
            const { updateCommand } = await import(new URL("./version.js", import.meta.resolve(pkg)));
            assert.equal(updateCommand({ npm_command: "exec" }), "npx " + pkg + "@latest");
          }
          for (const subpath of ["", "/server"]) {
            const legacy = await import("@openai/codex-security" + subpath);
            const current = await import("@openai/daybreak" + subpath);
            assert.deepEqual(Object.keys(current), Object.keys(legacy));
          }
        `,
        ],
        { cwd: consumer, env: environment },
      );
    },
    { audit },
  );
}
