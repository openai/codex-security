import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  runSmokeCommand as run,
  smokeEnvironment,
  compileConsumer,
  verifyInstalledCli,
  verifyScopedCli,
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
    const name = "@openai/daybreak";
    verifyScopedCli(consumer, npm, name, version);
    await compileConsumer(consumer, name);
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
