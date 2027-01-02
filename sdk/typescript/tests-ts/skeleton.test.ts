import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, expectTypeOf, test } from "bun:test";
import packageJson from "../package.json" with { type: "json" };
import { parse } from "smol-toml";
import {
  type AttackPathDataflow,
  type AttackPathReachability,
  type DeduplicationReviewRequest,
  type DeduplicationReviewRunner,
  type RemediationExecutionRequest,
  type RemediationExecutor,
  type ScanTargetRecord,
  type ValidationProvider,
  CodexSecurity,
  type ScanOptions,
} from "../src/index.js";
import { bashCommand, runCommand, writeSource } from "./support/shell.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { workflow, type WorkflowStep } from "./support/workflow.js";

describe("TypeScript package skeleton", () => {
  const ci = workflow("node-ci");
  const quality = workflow("test-quality");

  type Revision = Extract<ScanTargetRecord, { kind: "git_revision" }>;
  type Snapshot = Exclude<ScanTargetRecord, Revision>;
  expectTypeOf<Revision["revision"]>().toEqualTypeOf<string>();
  expectTypeOf<Snapshot["snapshotDigest"]>().toEqualTypeOf<string>();

  type Handler<T> = (input: T) => never;
  type PatchOnly = Extract<RemediationExecutionRequest, { operation: "patch" }>;
  expectTypeOf<Handler<PatchOnly>>().not.toExtend<RemediationExecutor["run"]>();
  expectTypeOf<Handler<string>>().not.toExtend<
    ValidationProvider["validate"]
  >();
  expectTypeOf<Handler<string[]>>().not.toExtend<
    NonNullable<ValidationProvider["validateBatch"]>
  >();
  type Screening = DeduplicationReviewRequest & { stage: "screening" };
  expectTypeOf<Handler<Screening>>().not.toExtend<
    DeduplicationReviewRunner["run"]
  >();

  expectTypeOf<AttackPathDataflow["transformations"]>().toEqualTypeOf<
    string[] | undefined
  >();
  expectTypeOf<AttackPathReachability["attacker"]>().toEqualTypeOf<
    string | undefined
  >();

  test("usage observer types expose asynchronous completion", () => {
    type Name = "onMeasurement" | "onUsage" | "onUsageObservation";
    type Results = { [K in Name]: ReturnType<NonNullable<ScanOptions[K]>> };
    expectTypeOf<Results>().toEqualTypeOf<Record<Name, void | Promise<void>>>();
  });

  test("advertises the tested Node.js 22, 24, and 26 release lines", () => {
    for (const version of ["22.22.2", "24.15.0", "26.0.0"]) {
      expect(
        Bun.semver.satisfies(version, packageJson.engines.node),
        version,
      ).toBe(true);
    }
    for (const version of [
      "22.22.1",
      "23.5.0",
      "24.14.0",
      "25.0.0",
      "27.0.0",
    ]) {
      expect(
        Bun.semver.satisfies(version, packageJson.engines.node),
        version,
      ).toBe(false);
    }
  });

  function requiredSteps(steps: WorkflowStep[], names: string[]) {
    const selected = steps.filter(
      (step) => names.includes(step.name!) && !step["continue-on-error"],
    );
    expect(selected.map((step) => step.name)).toEqual(names);
    return selected;
  }

  test("runs Bun once per OS and checks every supported Node runtime with the installed package", () => {
    expect(ci.jobs["test"]?.strategy?.matrix).toEqual({
      os: ["ubuntu-latest", "macos-latest"],
      shard: [1, 2, 3, 4, 5, 6],
    });
    expect(ci.jobs["compatibility"]?.strategy?.matrix).toBe(
      "${{ fromJSON(needs.classify-changes.outputs.compatibility-matrix) }}",
    );
    expect(ci.jobs["windows-test"]?.strategy?.matrix).toEqual({
      shard: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
    });
    const steps = ci.jobs["compatibility"]!.steps!;
    const [node, inspection] = requiredSteps(steps, [
      "Set up Node.js",
      "Inspect installed package",
    ]);
    expect(node?.uses).toMatch(/^actions\/setup-node@[a-f0-9]{40}$/);
    expect(node?.with?.["node-version"]).toBe("${{ matrix.node }}");
    expect(inspection).toMatchObject({
      run: "node scripts/check-package.mjs ../../dist/*.tgz",
      shell: "bash",
    });
    expect(inspection?.if).toBeUndefined();
    expect(
      steps.some((step) => step.uses?.startsWith("oven-sh/setup-bun@")),
    ).toBe(false);
  });

  test("reuses npm downloads on a lockfile miss within the same platform and architecture", async () => {
    const [setup, resolver, restore] = requiredSteps(
      ci.jobs["compatibility"]!.steps!,
      [
        "Set up Node.js",
        "Resolve npm download cache",
        "Restore previous npm downloads",
        "Inspect installed package",
      ],
    );
    expect(setup?.with?.["cache"]).toBe("npm");
    const key = "${{ steps.node.outputs.cache-primary-key }}";
    expect(resolver?.env?.["PRIMARY_CACHE_KEY"]).toBe(key);
    expect(resolver?.if).toBe("steps.node.outputs.cache-hit != 'true'");
    expect(restore?.uses).toStartWith("actions/cache/restore@");
    expect(restore).toMatchObject({
      if: resolver!.if,
      with: {
        path: "${{ steps.npm-cache.outputs.path }}",
        key,
        "restore-keys": "${{ steps.npm-cache.outputs.restore-prefix }}",
      },
    });

    await using fixture = await scopedTemporaryDirectory("npm cache ");
    const cache = join(fixture.path, "downloads");
    const result = await runCommand(
      bashCommand(),
      ["-e", "-c", resolver!.run!],
      {
        cwd: fixture.path,
        env: {
          ...process.env,
          npm_config_cache: cache,
          GITHUB_OUTPUT: "output",
          PRIMARY_CACHE_KEY: `node-cache-Windows-arm64-npm-${"a".repeat(64)}`,
        },
      },
    );
    expect(result.status, result.stderr).toBe(0);
    const output = await readFile(join(fixture.path, "output"), "utf8");
    expect(output.trim().split(/\r?\n/u)).toEqual([
      `path=${cache}`,
      "restore-prefix=node-cache-Windows-arm64-npm-",
    ]);
  });

  test("randomizes tests and keeps the default and Windows CI timeouts", async () => {
    const bunConfig = parse(
      await readFile(new URL("../bunfig.toml", import.meta.url), "utf8"),
    );
    expect(packageJson.scripts.test).toBe(
      "node scripts/sync-patchflow.mjs && node --run build:plugin && bun test --timeout 30000 ./tests-ts",
    );
    expect(bunConfig).toMatchObject({ test: { randomize: true } });
    expect(packageJson.scripts["test:ci"]).toContain("pnpm run test ");
    expect(
      ci.jobs["test"]?.steps?.find(({ name }) => name === "Test")?.run,
    ).toContain("--seed=${{ github.run_number }}");
    expect(ci.jobs["windows-test"]?.steps).toContainEqual(
      expect.objectContaining({
        run: "node --experimental-strip-types sdk/typescript/scripts/run-ci-tests.mts ${{ matrix.shard }}/14 --seed=${{ github.run_number }}",
      }),
    );
  });

  test("requires the native contracts on all three platforms", () => {
    const job = ci.jobs["plugin-source"]!;
    expect(job.strategy?.matrix).toEqual({
      os: ["ubuntu-latest", "macos-latest", "windows-latest"],
    });
    const [setup, install, compile, gate, contracts] = requiredSteps(
      job.steps!,
      [
        "Set up TypeScript tools",
        "Install plugin dependencies",
        "Compile source checks",
        "Test the native report gate",
        "Test native platform contracts",
      ],
    );
    expect(setup?.uses).toBe("./.github/actions/setup-tools");
    expect(install?.run).toBe(
      "pnpm --dir plugins/codex-security/mcp-app install --frozen-lockfile",
    );
    expect(compile?.run).toBe(
      "pnpm --dir plugins/codex-security/mcp-app exec tsc -p ../../../sdk/typescript/tsconfig.ci.json --typeRoots ./node_modules/@types",
    );
    for (const step of [setup, install, compile, gate, contracts])
      expect(step?.if).toBeUndefined();
    expect(contracts?.run).toContain(
      "--test-reporter=./.github/scripts/require_native_report.mjs",
    );
    expect(contracts?.run).toContain(
      "plugins/codex-security/mcp-app/tests/test_*_native.ts",
    );
  });

  test("requires the deterministic eval suites and their cross-project dependency pin", async () => {
    const requiredSteps = ci.jobs["eval-contracts"]!.steps!.filter(
      (step) => !step.if && !step["continue-on-error"],
    );
    // Exercise every naming pattern without spawning a process per tracked test.
    const files = [
      "evals/records/test_severity_agreement.mts",
      "evals/new/test-example.mts",
      "evals/new/test-example.mjs",
      "evals/new/test_example.mjs",
      "evals/triage-finding/scripts/test-example.mts",
      "evals/triage-finding/sastbench/scripts/test-example.mts",
      "evals/dependency-validation/upstream/fixtures/zip/test_catalog.mts",
      "sdk/typescript/tests-ts/codex-dependency-pins.test.ts",
    ];
    await using fixture = await scopedTemporaryDirectory("eval discovery ");
    const root = fixture.path;
    for (const file of files)
      writeSource(root, file, `console.log("ran ${file}")`);
    const manifest = "evals/triage-finding/package.json";
    const cwd = join(import.meta.dir, "../../..");
    writeSource(root, manifest, await readFile(join(cwd, manifest)));
    for (const excluded of [
      "evals/records/dependency-severity.mts",
      "evals/new/fixtures/test_example.mjs",
    ])
      writeSource(root, excluded, 'throw Error("unexpected eval")');
    const cli = "evals/dependency-validation/run.mjs";
    writeSource(root, cli, 'console.log(process.argv.slice(2).join(" "))');

    let output = "";
    for (const step of requiredSteps) {
      if (!step.run?.match(/^(node|bun) /)) continue;
      const result = await runCommand(bashCommand(), ["-e", "-c", step.run], {
        cwd: join(root, step["working-directory"] ?? "."),
      });
      expect(result.status, result.stdout + result.stderr).toBe(0);
      output += result.stdout;
    }
    expect(output.match(/ran \S+/g)?.toSorted()).toEqual(
      files.map((file) => `ran ${file}`).sort(),
    );
    expect(output).toContain(
      "contracts --cli sdk/typescript/bin/codex-security.mjs",
    );
    const setup = requiredSteps.find(
      (step) => step.uses === "./.github/actions/setup-tools",
    );
    expect(setup?.with?.["node-version"]).toBe("24.15.0");
    expect(
      String(setup?.with?.["cache-dependency-path"]).trim().split("\n"),
    ).toEqual([
      "sdk/typescript/pnpm-lock.yaml",
      "plugins/codex-security/mcp-app/pnpm-lock.yaml",
      "evals/triage-finding/pnpm-lock.yaml",
    ]);
  });

  test("checks one archive and restores its plugin before every test shard", () => {
    const [, upload] = requiredSteps(ci.jobs["package"]!.steps!, [
      "Inspect archive contents",
      "Upload package for this commit",
    ]);
    expect(upload?.with).toMatchObject({
      name: "package-${{ github.sha }}",
      "if-no-files-found": "error",
    });
    for (const name of ["test", "windows-test", "mcp", "compatibility"]) {
      const job = ci.jobs[name]!;
      expect(job.needs).toContain("package");
      expect(
        job.steps!.find(
          ({ name }) => name === "Download package for this commit",
        )?.with,
      ).toEqual({ name: "package-${{ github.sha }}", path: "dist" });
    }
    for (const [job, testStep] of [
      ["test", "Test"],
      ["windows-test", "Test shard ${{ matrix.shard }}"],
      ["mcp", "Test MCP app"],
    ] as const) {
      const [restore] = requiredSteps(ci.jobs[job]!.steps!, [
        "Restore bundled plugin",
        testStep,
      ]);
      expect(restore?.run).toContain("package/_bundled_plugin");
    }
  });

  test("runs static checks independently and keeps diagnostic uploads non-blocking", () => {
    const steps = Object.values(ci.jobs).flatMap((job) => job.steps ?? []);
    expect(ci.jobs["static-checks"]?.needs).toBe("classify-changes");
    expect(ci.jobs["package"]?.needs).toBe("classify-changes");
    for (const [name, job, command] of [
      [
        "Check plugin source boundary",
        "package",
        "node sdk/typescript/scripts/check-plugin-source.mjs",
      ],
      ["Typecheck", "static-checks", "pnpm --dir sdk/typescript run types"],
      [
        "Check unused files and exports with Knip",
        "static-checks",
        "pnpm run knip",
      ],
      [
        "Check formatting",
        "static-checks",
        "pnpm --dir sdk/typescript run format",
      ],
      [
        "Check MCP formatting",
        "static-checks",
        'pnpm --dir plugins/codex-security/mcp-app exec prettier --check "**/*.{cjs,cts,js,jsx,mjs,mts,ts,tsx}"',
      ],
      [
        "Audit production dependencies",
        "static-checks",
        "pnpm --dir sdk/typescript run audit:prod",
      ],
    ] as const) {
      const check = ci.jobs[job]!;
      expect(check["continue-on-error"]).toBeFalsy();
      const matches = check.steps!.filter((step) => step.name === name);
      expect(matches).toHaveLength(1);
      expect(matches[0]!.if).toBeUndefined();
      expect(matches[0]!["continue-on-error"]).toBeFalsy();
      expect(matches[0]!.run?.trim()).toBe(command);
    }
    for (const name of [
      "Upload test reports",
      "Upload Windows test reports",
      "Upload MCP test reports",
      "Upload native test reports",
    ]) {
      expect(steps.find((step) => step.name === name)).toMatchObject({
        if: "always()",
        "continue-on-error": true,
      });
    }
  });

  test("keeps machine-wide policy changes out of shared and diagnostic shards", () => {
    const windows = ci.jobs["windows-test"]!.steps!;
    expect(
      windows.find((step) => step.name === "Test shard ${{ matrix.shard }}")
        ?.env?.["CODEX_SECURITY_ALLOW_MACHINE_POLICY_TEST"],
    ).toBe("false");
    expect(
      windows.find(
        (step) => step.name === "Test machine-wide PowerShell policy",
      ),
    ).toMatchObject({
      if: "matrix.shard == 3 && runner.environment == 'github-hosted'",
      env: { CODEX_SECURITY_ALLOW_MACHINE_POLICY_TEST: "true" },
      "timeout-minutes": 7,
      run: "bun test --timeout 360000 ./tests-ts/windows-machine-policy.test.ts",
    });
    expect(Object.keys(quality.on).sort()).toEqual([
      "schedule",
      "workflow_call",
      "workflow_dispatch",
    ]);
    expect(ci.jobs).not.toHaveProperty("test-quality");
    expect(quality.env?.["CODEX_SECURITY_ALLOW_MACHINE_POLICY_TEST"]).toBe(
      "false",
    );
    expect(quality.env?.["CODEX_SECURITY_INTEGRATION"]).toBe("0");
  });

  test("keeps shard layouts reproducible and report uploads rerunnable", () => {
    const runner = quality.jobs["runner"]!;
    const seed =
      "${{ github.event_name == 'pull_request' && 1 || github.run_number }}";
    expect(quality.env).not.toHaveProperty("CODEX_SECURITY_PROPERTY_SEED");
    expect(runner.env?.["CODEX_SECURITY_PROPERTY_SEED"]).toBe(seed);
    for (const trigger of ["workflow_call", "workflow_dispatch"]) {
      expect(quality.on[trigger]).toMatchObject({
        inputs: { "compare-layouts": { type: "boolean", default: true } },
      });
    }
    expect(quality.jobs["properties"]).toMatchObject({
      env: { CODEX_SECURITY_PROPERTY_SEED: "${{ github.run_number }}" },
      strategy: {
        matrix: { os: ["ubuntu-latest", "macos-latest", "windows-latest"] },
      },
    });
    for (const job of [
      runner,
      ci.jobs["test"]!,
      ci.jobs["windows-test"]!,
      quality.jobs["mutation"]!,
    ]) {
      expect(
        job.steps!.filter(({ uses }) => uses?.startsWith("oven-sh/setup-bun@")),
      ).toMatchObject([{ with: { "bun-version-file": ".bun-version" } }]);
      for (const step of job.steps!) {
        expect(step.run ?? "").not.toMatch(
          /--(?:parallel|isolate)(?:[=\s]|$)/u,
        );
      }
    }
    const [ripgrep, execution] = requiredSteps(runner.steps!, [
      "Install ripgrep",
      "Test shard layout",
    ]);
    expect(ripgrep).toMatchObject({
      if: "runner.os == 'Linux'",
      run: ci.jobs["test"]!.steps!.find(
        (step) => step.name === "Install ripgrep",
      )?.run,
    });
    expect(execution).toMatchObject({
      "working-directory": "sdk/typescript",
    });
    expect(execution?.run).toContain(
      "scripts/run-ci-tests.mts ${{ env.SHARD }}",
    );
    expect(execution?.run).toContain(
      "--seed=${{ env.CODEX_SECURITY_PROPERTY_SEED }}",
    );

    const uploads = [...Object.values(ci.jobs), ...Object.values(quality.jobs)]
      .flatMap((job) => job.steps ?? [])
      .filter((step) => step.uses?.startsWith("actions/upload-artifact@"));
    for (const upload of uploads) {
      expect(upload.with?.["overwrite"]).toBe(true);
    }
    expect(
      uploads.find((step) => step.name === "Upload mutation report"),
    ).toMatchObject({ "continue-on-error": true });
    const runnerUpload = uploads.find(
      (step) => step.name === "Upload runner report",
    );
    expect(runnerUpload).not.toHaveProperty("continue-on-error");
    expect(runnerUpload?.with?.["name"]).toBe("runner-${{ env.REPORT_ID }}");
    expect(runner.env?.["SHARD"]).toBe(
      "${{ matrix.target.shard }}/${{ matrix.target.count }}",
    );
    expect(runner.env?.["REPORT_ID"]).toBe(
      "${{ matrix.target.os }}-${{ matrix.target.mode }}-${{ matrix.target.shard }}",
    );
    expect(
      quality.jobs["mutation"]?.steps!.find(
        (step) => step.name === "Run mutation trial",
      ),
    ).not.toHaveProperty("continue-on-error");
  });

  test("builds packages without a preinstalled package manager", () => {
    for (const script of [
      packageJson.scripts.build,
      packageJson.scripts["build:plugin"],
      packageJson.scripts.prepack,
    ]) {
      expect(script).not.toMatch(/\b(?:pnpm|npm|bun)\b/u);
    }
  });

  test("blocks CI and releases when the production dependency audit fails", () => {
    expect(packageJson.scripts["audit:prod"]).toBe(
      "pnpm audit --prod --audit-level high",
    );
    for (const { jobs } of [ci, workflow("node-release")]) {
      const audits = Object.values(jobs)
        .flatMap((job) => job.steps ?? [])
        .filter((step) => step.name === "Audit production dependencies");
      expect(audits.length).toBeGreaterThan(0);
      for (const audit of audits) {
        expect(audit).not.toHaveProperty("continue-on-error");
        expect(audit.run).toMatch(
          /^(?:sfw )?pnpm --dir sdk\/typescript run audit:prod$/u,
        );
      }
    }
  });

  test("the client identifies the SDK and executable dependencies shipped with the package", async () => {
    const client = new CodexSecurity();
    expect(client.metadata).toEqual({
      sdk: "@openai/codex-sdk",
      sdkVersion: packageJson.dependencies["@openai/codex-sdk"],
      executable: "@openai/codex",
      executableVersion: packageJson.dependencies["@openai/codex"],
    });
    await client.close();
  });
});
