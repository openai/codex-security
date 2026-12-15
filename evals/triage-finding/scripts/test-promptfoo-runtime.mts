#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { parse } from "yaml";
import runtimeVars from "./runtime-vars.mts";

const root = path.resolve(import.meta.dirname, "..");
const read = (file: string) => fs.readFileSync(path.join(root, file), "utf8");
const config = (file: string) => parse(read(file));

test("legacy variables stay usable without a staged runtime", () => {
  const fixture = "evals/triage-finding/fixtures/policy-repo";
  const bindings = runtimeVars({ target_repo: fixture });
  assert.equal(bindings.target_repo, path.resolve(root, "../..", fixture));
  assert.equal(
    bindings.sastbench_git_cache_root,
    path.join(root, "artifacts/sastbench-git-cache"),
  );
  for (const target_repo of [
    path.join(root, "opaque-target"),
    "https://github.com/example/repository",
    "No explicit repository supplied by the user.",
  ])
    assert.equal(runtimeVars({ target_repo }).target_repo, target_repo);
});

test("calibration rebinds saved targets using case, environment, then default root", (t) => {
  const old = process.env.TRIAGE_CALIBRATION_ROOT;
  t.after(() => {
    if (old === undefined) delete process.env.TRIAGE_CALIBRATION_ROOT;
    else process.env.TRIAGE_CALIBRATION_ROOT = old;
  });
  const explicit = path.join(root, "case # space");
  const ambient = path.join(root, "env # space");
  const target = (calibration_repo_root = "") =>
    runtimeVars({
      calibration_repo: "opaque",
      calibration_repo_root,
      target_repo: "stale checkout",
    }).target_repo;
  process.env.TRIAGE_CALIBRATION_ROOT = ambient;
  assert.equal(target(explicit), path.join(explicit, "opaque"));
  assert.equal(target(), path.join(ambient, "opaque"));
  process.env.TRIAGE_CALIBRATION_ROOT = "";
  assert.equal(target(), path.join(root, "artifacts/calibration-repos/opaque"));
});

test("each suite selects a read-only workspace profile without network, global plugins or memory", () => {
  for (const file of [
    "promptfooconfig.yaml",
    "promptfooconfig.calibration.yaml",
    "promptfooconfig.sastbench.yaml",
  ]) {
    const { id, config: provider } = config(config(file).providers[0].$ref);
    assert.match(id, /^openai:codex-sdk:/);
    const cli = provider.cli_config;
    assert.deepEqual(cli.permissions[cli.default_permissions], {
      filesystem: { ":minimal": "read", ":workspace_roots": "read" },
      network: { enabled: false },
    });
    assert.partialDeepStrictEqual(cli.features, {
      plugins: false,
      memories: false,
    });
    assert.equal(provider.approval_policy, "never");
    assert.equal(provider.skip_git_repo_check, true);
    assert.equal(provider.cli_env?.CODEX_MCP_NODE_PATH, undefined);
    assert.equal(provider.working_dir, undefined);
    assert.equal(provider.sandbox_mode, undefined);
    assert.equal(provider.network_access_enabled, undefined);
  }
  assert.equal(
    config("promptfooconfig.calibration-smoke.yaml").$ref,
    "./promptfooconfig.calibration.yaml",
  );
  assert.match(
    read("prompts/triage-request.txt"),
    /plugins\/codex-security\/skills\/triage-finding\/SKILL\.md/,
  );
});
