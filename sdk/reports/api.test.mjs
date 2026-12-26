import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

test("reports referenced types but ignores documentation-only changes", (t) => {
  const root = mkdtempSync(join(tmpdir(), "sdk-api-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const side of ["base", "current"]) {
    const sdk = join(root, side, "sdk/typescript");
    mkdirSync(join(sdk, "dist"), { recursive: true });
    const write = (file, text) => writeFileSync(join(sdk, file), text);
    write(
      "package.json",
      JSON.stringify({
        name: "fixture",
        exports: {
          ".": { types: "./dist/index.d.ts" },
          "./server": { types: "./dist/server.d.ts" },
        },
      }),
    );
    write(
      "tsconfig.build.json",
      '{"compilerOptions":{"skipLibCheck":true,"types":["node"]}}',
    );
    mkdirSync(join(sdk, "node_modules/@types/node"), { recursive: true });
    write(
      "node_modules/@types/node/index.d.ts",
      "declare namespace NodeJS { interface ProcessEnv { PATH?: string } }",
    );
    write(
      "dist/index.d.ts",
      (side === "base" ? "" : "/** A label. */\n") +
        "export type Label = keyof NodeJS.ProcessEnv;\n",
    );
    write(
      "dist/server.d.ts",
      `type Result = "${side}";\nexport declare function read(): Result;\nexport {};\n`,
    );
  }
  const run = () =>
    execFileSync(
      process.execPath,
      [join(import.meta.dirname, "api.mjs"), "../base", "../reports"],
      {
        cwd: join(root, "current"),
        env: { ...process.env, GITHUB_STEP_SUMMARY: join(root, "summary") },
        stdio: "pipe",
      },
    );
  run();
  const read = (file) => readFileSync(join(root, file), "utf8");
  assert.equal(read("reports/index.diff"), "");
  assert.match(read("reports/server.diff"), /^\+type Result = "current";$/m);
  assert.doesNotMatch(read("summary"), /Result/);
  assert.match(read("summary"), /server\.diff/);

  rmSync(join(root, "base/sdk/typescript/dist/index.d.ts"));
  assert.throws(run, /index\.d\.ts/);
});
