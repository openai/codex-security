import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir, devNull } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { proposePatch } from "./propose.mjs";

function fixture(t, child) {
  const root = mkdtempSync(join(tmpdir(), "propose-test-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "case");
  const repo = join(root, "original");
  const cli = join(root, "cli.mjs");
  mkdirSync(dir);
  mkdirSync(repo);
  writeFileSync(cli, child);
  const git = (...args) =>
    execFileSync("git", args, {
      cwd: repo,
      encoding: "utf8",
      env: {
        PATH: process.env.PATH,
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: devNull,
      },
    }).trim();
  git("init", "--quiet", "--template=");
  function commit(text) {
    writeFileSync(join(repo, "app"), text);
    git("add", "app");
    git(
      "-c",
      "user.name=Test",
      "-c",
      "user.email=test@example.invalid",
      "commit",
      "-qm",
      text,
    );
    return git("rev-parse", "HEAD");
  }
  const revision = commit("old");
  const head = commit("latest");
  writeFileSync(join(repo, "app"), "local edits");
  writeFileSync(join(repo, ".env"), "secret");
  return {
    dir,
    revision,
    git,
    run: () =>
      proposePatch({ dir, repo, revision, finding: "Review app" }, cli),
    check: () => {
      assert.equal(git("rev-parse", "HEAD"), head);
      assert.equal(readFileSync(join(repo, "app"), "utf8"), "local edits");
      assert.equal(git("status", "--porcelain"), "M app\n?? .env");
      assert.deepEqual(readdirSync(root).sort(), [
        "case",
        "cli.mjs",
        "original",
      ]);
    },
  };
}

test("proposal uses the pinned commit, excludes local secrets and includes new files", async (t) => {
  const settings = {
    SPLUNK_TOKEN: "synthetic",
    CODEX_CLI_PATH: process.execPath,
    OPENAI_BASE_URL: "https://provider.example.invalid/v1",
    https_proxy: "http://proxy.example.invalid",
  };
  for (const [name, value] of Object.entries(settings)) {
    const original = process.env[name];
    process.env[name] = value;
    t.after(() => {
      if (original === undefined) delete process.env[name];
      else process.env[name] = original;
    });
  }
  const f = fixture(
    t,
    `
    import assert from 'node:assert/strict';
    import { existsSync, readFileSync, writeFileSync } from 'node:fs';
    assert.equal(process.env.SPLUNK_TOKEN, undefined);
    assert.equal(process.env.CODEX_CLI_PATH, process.execPath);
    assert.equal(process.env.OPENAI_BASE_URL, 'https://provider.example.invalid/v1');
    assert.equal(process.env.https_proxy, 'http://proxy.example.invalid');
    assert.equal(existsSync('.env'), false);
    assert.equal(readFileSync(process.argv[3], 'utf8'), 'Review app');
    assert.deepEqual(process.argv.slice(4), ['--verification-mode','standard','--json']);
    if (process.argv[2] === 'verify-fix') {
      assert.equal(readFileSync('app', 'utf8'), 'new');
      assert.equal(readFileSync('test', 'utf8'), 'regression');
      console.log(JSON.stringify({repository:process.cwd(),results:[{id:"finding-1",status:"fixed",evidence:"Synthetic regression check."}]}));
      process.exit(0);
    }
    assert.equal(process.argv[2], 'patch');
    assert.equal(readFileSync('app', 'utf8'), 'old');
    writeFileSync('app','new');
    writeFileSync('test','regression');
    console.log(JSON.stringify({applied:true,files:['test','app']}));
  `,
  );
  const { files, path, verification } = await f.run();
  assert.deepEqual(files, ["app", "test"]);
  const diff = readFileSync(path, "utf8");
  const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
  assert.equal(verification.revision, f.revision);
  assert.equal(verification.diffSha256, hash(diff));
  assert.equal(verification.findingSha256, hash("Review app"));
  assert.equal(verification.evidence, "Synthetic regression check.");
  assert.match(diff, /-old/);
  assert.match(diff, /\+regression/);
  f.check();
});

test("a relative Codex executable cannot be selected from the candidate", async (t) => {
  const original = process.env.CODEX_CLI_PATH;
  process.env.CODEX_CLI_PATH = "./tool";
  t.after(() => {
    if (original === undefined) delete process.env.CODEX_CLI_PATH;
    else process.env.CODEX_CLI_PATH = original;
  });
  const f = fixture(t, "");
  await assert.rejects(f.run(), /absolute CODEX_CLI_PATH/);
  assert.deepEqual(readdirSync(f.dir), []);
  f.check();
});

for (const [name, reply, failure] of [
  [
    "failed",
    "process.exitCode=2; console.log(JSON.stringify({error:{code:'PATCH_FAILED'}}))",
    /PATCH_FAILED/,
  ],
  ["no changes", "console.log(JSON.stringify({applied:false}))", /no patch/],
  [
    "incorrect files",
    "console.log(JSON.stringify({applied:true,files:['other']}))",
    /do not match/,
  ],
  ["empty output", "", /no valid JSON/],
]) {
  test(`no proposal for ${name}`, async (t) => {
    const f = fixture(
      t,
      "import {writeFileSync} from 'node:fs'; writeFileSync('app','partial'); " +
        reply,
    );
    await assert.rejects(f.run(), failure);
    assert.deepEqual(readdirSync(f.dir), []);
    f.check();
  });
}

for (const [name, change] of [
  ["missing evidence", "item.evidence = '  '"],
  ["inconclusive result", "item.status = 'inconclusive'"],
  ["another finding", "item.id = 'finding-2'"],
  ["another checkout", "report.repository = '../checkout'"],
  ["candidate edits", "writeFileSync('app', 'reverted')"],
  [
    "candidate edits hidden from git diff",
    `execFileSync('git', ['update-index', '--assume-unchanged', 'app']);
    writeFileSync('app', 'reverted');
    execFileSync('git', ['diff', '--exit-code']);`,
  ],
  ["modified finding", "writeFileSync(process.argv[3], 'Something else')"],
]) {
  test(`verification rejects ${name}`, async (t) => {
    const f = fixture(
      t,
      `
      import { execFileSync } from 'node:child_process';
      import { writeFileSync } from 'node:fs';
      if (process.argv[2] === 'patch') {
        writeFileSync('app','new');
        console.log(JSON.stringify({applied:true, files:['app']}));
      } else {
        const item = {id:'finding-1',status:'fixed',evidence:'Synthetic check'};
        const report = {repository:process.cwd(),results:[item]};
        ${change}
        console.log(JSON.stringify(report));
      }
    `,
    );
    await assert.rejects(
      f.run(),
      /did not establish|Candidate or finding changed|assume-unchanged/,
    );
    assert.deepEqual(readdirSync(f.dir), []);
    f.check();
  });
}

// Exercise the built CLI and its real JSON contract. Only the Codex
// app-server is replaced with the SDK's offline test double.
const sdk = new URL("../../sdk/typescript/", import.meta.url);
const proxy = new URL("tests-ts/fixtures/skill-provider-auth.mjs", sdk).href;
const cli = new URL("dist/cli.js", sdk).href;
for (const mode of ["success", "auth", "sandbox", "unchecked"]) {
  test(
    `cs patch with a synthetic provider: ${mode}`,
    { skip: process.platform === "win32" },
    async (t) => {
      const backend = `#!/usr/bin/env node
      process.env.SYNTHETIC_PROVIDER_LOG = process.cwd() + '/../log';
      if (process.cwd().endsWith('/candidate')) {
        if ('${mode}' !== 'unchecked') process.env.SYNTHETIC_SKILL_COMMAND='verify-fix';
      } else process.env.SYNTHETIC_PATCH_FILE = process.cwd() + '/app';
      if ('${mode}' === 'auth') process.env.SYNTHETIC_REJECT_REQUEST = 'turn/start';
      if ('${mode}' === 'sandbox') process.env.SYNTHETIC_PREFLIGHT_RESPONSE =
        JSON.stringify({ result: { exitCode: 1, stderr: 'SYNTHETIC_SECRET' } });
      await import(${JSON.stringify(proxy)});
    `;
      const f = fixture(
        t,
        `
      import { mkdirSync, writeFileSync } from 'node:fs';
      import { resolve } from 'node:path';
      delete process.env.OPENAI_API_KEY;
      Object.assign(process.env, {
        CODEX_API_KEY: 'sk-proj-SYNTHETIC_KEY',
        CODEX_CLI_PATH: resolve('../proxy.mjs'),
        CODEX_HOME: resolve('../home'),
        CODEX_SECURITY_STATE_DIR: resolve('../state'),
      });
      mkdirSync(process.env.CODEX_HOME,{recursive:true});
      writeFileSync(process.env.CODEX_CLI_PATH, ${JSON.stringify(backend)}, {mode: 0o700});
      globalThis.fetch = async () => { throw new Error('Network disabled'); };
      const { runCli } = await import(${JSON.stringify(cli)});
      process.exitCode = await runCli();
    `,
      );
      if (mode === "success") {
        const { path, verification } = await f.run();
        assert.equal(verification.status, "fixed");
        assert.equal(verification.evidence, "Synthetic verification");
        assert.match(readFileSync(path, "utf8"), /\+fixed/);
      } else {
        await assert.rejects(f.run(), (error) => {
          assert.match(
            error.message,
            {
              auth: /cs login --device-auth/,
              sandbox: /SANDBOX_UNAVAILABLE/,
              unchecked: /cs verify-fix failed/,
            }[mode],
          );
          assert.doesNotMatch(error.message, /SYNTHETIC_SECRET/);
          return true;
        });
        assert.deepEqual(readdirSync(f.dir), []);
      }
      f.check();
    },
  );
}
