import type { DeferredCoverage } from "../src/models.js";
import { setFindingIdentity, sha256 } from "./support/finding-identity.js";
import { createRequire } from "node:module";
import {
  chmod,
  cp,
  lstat,
  mkdir,
  readFile,
  realpath,
  rename,
  symlink,
  type FileHandle,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, test, mock, spyOn } from "bun:test";
import {
  ContractValidationError,
  loadContract,
  ScanResult,
} from "../src/index.js";
import {
  loadContractWithScanDirectory,
  readScanFile,
  sameCheckedFileDevice,
  validatedFileDigests,
} from "../src/contract.js";
import type { NormalizedTarget, ScanExpectation } from "../src/index.js";
import { PLUGIN_ROOT } from "./plugin-root.js";
import { useTestPython } from "./support/python.js";
import { runPythonJsonProbe, runPython } from "./support/python-probe.js";
import { completedEvents, runEvents } from "./support/api-events.js";
import { createContractTestFixtures } from "./support/contract-fixture.js";
import { reseal } from "./support/sealed-scan.js";
import { readJson as readJsonFile, writeJson } from "./support/json.js";
import { runTestInSubprocess } from "./support/test-subprocess.js";

const pythonExecutable = useTestPython();

const { temporaryDirectory, cleanup, copyExample } =
  createContractTestFixtures();

afterEach(cleanup);

const readJson = readJsonFile<Record<string, any>>;

const load = (scanDir: string, expectation?: ScanExpectation) =>
  loadContract(scanDir, {
    pluginRoot: PLUGIN_ROOT,
    ...(expectation && { expectation }),
  });
async function editableContract() {
  const scanDir = await copyExample();
  const paths = {
    manifest: join(scanDir, "scan-manifest.json"),
    findings: join(scanDir, "findings.json"),
    coverage: join(scanDir, "coverage.json"),
  };
  const documents = {
    manifest: await readJson(paths.manifest),
    findings: await readJson(paths.findings),
    coverage: await readJson(paths.coverage),
  };
  return {
    scanDir,
    ...documents,
    scan: documents.manifest["scan"],
    finding: documents.findings["findings"][0],
    manifestPath: paths.manifest,
    findingsPath: paths.findings,
    coveragePath: paths.coverage,
    async saveAndSeal(...changed: (keyof typeof documents)[]) {
      for (const name of changed) await writeJson(paths[name], documents[name]);
      await reseal(scanDir);
    },
  };
}

function finalize(scanDir: string, ...args: string[]) {
  const result = runPython(pythonExecutable() ?? "python", [
    join(PLUGIN_ROOT, "scripts", "finalize_scan_contract.py"),
    "--scan-dir",
    scanDir,
    ...args,
  ]);
  return {
    status: result.exitCode,
    output: new TextDecoder().decode(result.stdout),
    error: new TextDecoder().decode(result.stderr),
  };
}
function pythonExport(scanDir: string) {
  const { status, output, error } = finalize(
    scanDir,
    "--export-format",
    "json",
  );
  expect(status, error).toBe(0);
  return JSON.parse(output);
}
async function bothReject(
  scanDir: string,
  reason: string,
  pythonReason = reason,
) {
  await expect(load(scanDir)).rejects.toThrow(reason);
  const { status, error } = finalize(scanDir, "--export-format", "json");
  expect(status).not.toBe(0);
  expect(error).toContain(pythonReason);
}
const evidence = {
  id: "source",
  label: "Source",
  path: "src/x.ts",
  startLine: 41,
  code: "x()",
  explanation: "Synthetic source evidence.",
};

function expectation(
  target: NormalizedTarget,
  mode: "standard" | "deep" = "standard",
): ScanExpectation {
  return {
    repository: dirname(target.paths[0] ?? "/tmp"),
    repositoryRevision: "deadbeef",
    target,
    mode,
    pluginVersion: "0.1.0",
  };
}

describe("canonical scan contract", () => {
  test("re-finalizing an imported bundle preserves its sealed projections", async () => {
    const scanDir = await copyExample();
    const manifestPath = join(scanDir, "scan-manifest.json");
    const manifest = await readJson(manifestPath);
    const projections = ["report.md", "report.html", "exports/results.sarif"];
    for (const path of projections) {
      await mkdir(dirname(join(scanDir, path)), { recursive: true });
      await writeFile(join(scanDir, path), path);
      manifest["scan"].artifacts.push({
        path,
        sha256: sha256(path),
        mediaType: "text/plain",
      });
    }
    await writeJson(manifestPath, manifest);
    await load(scanDir);
    const result = finalize(scanDir);
    expect(result.status, result.error).toBe(0);
    for (const path of projections)
      expect(await readFile(join(scanDir, path), "utf8")).toBe(path);
    await load(scanDir);
  });

  test("uses an exact, regular-file reference to check mismatched Windows volume serials", async () => {
    const path = join(await copyExample(), "scan-manifest.json");
    const metadata = await lstat(path, { bigint: true });
    const dev = (1n << 60n) | BigInt.asUintN(32, metadata.dev);
    const exact = { dev, ino: metadata.ino, regular: true };
    const differentVolume = { ...exact, dev: dev ^ 1n };
    expect(Number(differentVolume.dev)).toBe(Number(dev));
    const differentInode = { ...exact, ino: exact.ino + 1n };
    const directory = { ...exact, regular: false };
    const close = mock(async () => {});
    function handle(identity: typeof exact) {
      return {
        stat: async () => ({ ...identity, isFile: () => identity.regular }),
        close,
      } as unknown as FileHandle;
    }
    const checked = { path, metadata };
    for (const [opened, reference, expected] of [
      [exact, exact, true],
      [differentVolume, exact, false],
      [differentVolume, differentVolume, true],
      [differentInode, differentInode, false],
      [exact, differentInode, false],
      [directory, exact, false],
      [exact, directory, false],
    ] as const) {
      const open = mock(async () => handle(reference));
      close.mockClear();
      expect(
        await sameCheckedFileDevice(
          handle(opened),
          checked,
          exact,
          "win32",
          open,
        ),
      ).toBe(expected);
      expect(close.mock.calls).toHaveLength(open.mock.calls.length);
    }
    const file = handle(exact);
    const reference = async () => file;
    const numbers = { dev: Number(metadata.dev), ino: Number(metadata.ino) };
    expect(
      await sameCheckedFileDevice(
        file,
        { path, metadata: numbers },
        { ...numbers, dev: Number(dev) },
        "win32",
        reference,
      ),
    ).toBe(true);
    expect(
      await sameCheckedFileDevice(file, checked, exact, "linux", reference),
    ).toBe(false);
    const ino = 1n << 60n;
    expect(
      await sameCheckedFileDevice(
        file,
        { path, metadata: { dev, ino } },
        { dev, ino: ino + 1n },
      ),
    ).toBe(false);
  });

  // macOS can reject the unreadable path before the checked open.
  test.skipIf(process.platform !== "linux" || process.geteuid?.() === 0)(
    "reports the permission error when opening an unreadable scan file",
    async () => {
      const scanDir = await realpath(await temporaryDirectory());
      const path = join(scanDir, "report.md");
      await writeFile(path, "Scan report", { mode: 0o000 });

      const reading = readScanFile(scanDir, "report.md", "scan report");
      await expect(reading).rejects.toBeInstanceOf(ContractValidationError);
      await expect(reading).rejects.toMatchObject({
        message: expect.stringContaining(
          "scan report: unable to open the checked regular file.",
        ),
        cause: expect.objectContaining({ code: "EACCES", path }),
      });
    },
  );

  test.skipIf(process.platform === "win32")(
    "rejects scan root replacement when numeric directory IDs collide",
    async () => {
      const title =
        "rejects scan root replacement when numeric directory IDs collide";
      if (runTestInSubprocess(import.meta.path, title)) return;
      const scanDir = await realpath(await copyExample());
      const before = 2n ** 60n;
      const after = before + 1n;
      expect(Number(before)).toBe(Number(after));
      const files: typeof import("node:fs/promises") = createRequire(
        import.meta.url,
      )("node:fs/promises");
      const original = { lstat: files.lstat, realpath: files.realpath };
      let replaced = false;
      const inspecting = spyOn(files, "lstat").mockImplementation((async (
        ...args: Parameters<typeof original.lstat>
      ) => {
        const metadata = await original.lstat(...args);
        if (args[0].toString() === scanDir) {
          const identity = replaced ? after : before;
          Object.defineProperty(metadata, "ino", {
            value:
              typeof metadata.ino === "bigint" ? identity : Number(identity),
          });
        }
        return metadata;
      }) as typeof original.lstat);
      const resolving = spyOn(files, "realpath").mockImplementation((async (
        ...args: Parameters<typeof original.realpath>
      ) => {
        const canonical = await original.realpath(...args);
        if (args[0].toString() === scanDir && !replaced) {
          replaced = true;
          await rename(scanDir, `${scanDir}.original`);
          await mkdir(scanDir, { mode: 0o700 });
        }
        return canonical;
      }) as typeof original.realpath);
      try {
        await expect(
          readScanFile(scanDir, "coverage.json", "coverage.json"),
        ).rejects.toThrow(
          "Scan directory must be an existing non-symlink directory",
        );
        expect(replaced).toBe(true);
      } finally {
        resolving.mockRestore();
        inspecting.mockRestore();
      }
    },
  );

  test("loads the unchanged plugin example with typed canonical names", async () => {
    const scanDir = await copyExample();
    const contract = await load(scanDir);
    expect(contract.manifest.documentType).toBe("codex-security.scan-manifest");
    expect(contract.manifest.scan.target.targetId).toBe(
      "target_sha256_example",
    );
    expect(contract.findings.findings[0]?.severity.level).toBe("high");
    expect(contract.review).toEqual({ excludedPaths: [], deferredCount: 0 });
    expect(contract.findings.scanId).toBe(contract.manifest.scan.id);
  });

  test("loads structured models with historical metadata extensions unchanged", async () => {
    const scanDir = await copyExample();
    const path = join(scanDir, "scan-manifest.json");
    const manifest = await readJson(path);
    for (const extensions of [
      { scope: "Repository-wide", origin: "legacy-import" },
      { scope: { includePaths: 42 }, origin: { tool: "legacy" } },
    ]) {
      const model = { summary: "Existing structured model.", ...extensions };
      manifest["scan"]["threatModel"] = model;
      await writeJson(path, manifest);
      const original = await readFile(path, "utf8");
      const contract = await load(scanDir);
      expect(contract.manifest.scan.threatModel).toEqual(model);
      expect(await readFile(path, "utf8")).toBe(original);
    }
  });

  test("preserves valid legacy details when a malformed sibling needs normalization", async () => {
    const { scanDir, finding, saveAndSeal } = await editableContract();
    const validation = {
      evidence: "single proof",
      counterEvidence: [],
      status: null,
      disposition: null,
      result: null,
    };
    for (const [fields, steps] of [
      [{ validation, code_evidence: null, root_cause: "" }, undefined],
      [
        { validation, code_evidence: [{ id: " ", code: " " }] },
        { first: "upload" },
      ],
      [{ validation: { evidence: [] } }, { first: "upload" }],
    ] as const) {
      Object.assign(finding, fields, { attackPath: { steps } });
      await saveAndSeal("findings");
      const loaded = (await load(scanDir)).findings.findings[0]!;
      expect(loaded).toMatchObject(fields);
      expect(loaded.attackPath?.steps).toBeUndefined();
    }
  });
  test("normalizes pre-typed sealed finding details without changing the artifact", async () => {
    const { scanDir, findings, findingsPath, saveAndSeal } =
      await editableContract();
    const legacyValidation = {
      evidence: { kind: "trace" },
      counterEvidence: [null, "The mitigation was checked."],
    };
    const legacyAttackPath = { steps: { first: "upload" } };
    findings["findings"][0]["validation"] = legacyValidation;
    findings["findings"][0]["attackPath"] = legacyAttackPath;
    findings["findings"][0]["root_cause"] = null;
    findings["findings"][0]["rootCause"] = {
      summary: "Synthetic legacy details.",
      evidenceRefs: [null, "evidence/source.md", 2],
    };
    findings["findings"][0]["code_evidence"] = [
      { id: "legacy-source", code: "legacy_source()" },
    ];
    await saveAndSeal("findings");

    const originalBytes = await readFile(findingsPath);
    const result = await loadContractWithScanDirectory(scanDir, {
      pluginRoot: PLUGIN_ROOT,
    });
    const loaded = result.contract;
    expect(
      validatedFileDigests.get(loaded.manifest)?.get("findings.json"),
    ).toBe(sha256(originalBytes));
    expect(loaded.findings.findings[0]?.code_evidence?.[0]?.id).toBe(
      "legacy-source",
    );
    const loadedFinding = loaded.findings.findings[0];
    expect(loadedFinding?.validation?.evidence).toBeUndefined();
    expect(loadedFinding?.validation?.counterEvidence).toEqual([
      "The mitigation was checked.",
    ]);
    expect(loadedFinding?.attackPath?.steps).toBeUndefined();
    expect(loadedFinding?.root_cause).toBeNull();
    expect(loadedFinding?.rootCause).toEqual({
      summary: "Synthetic legacy details.",
      evidenceRefs: ["evidence/source.md"],
    });
    expect(await readFile(findingsPath)).toEqual(originalBytes);
  });

  test("rejects malformed canonical root-cause details", async () => {
    const { scanDir, finding, saveAndSeal } = await editableContract();
    finding.rootCause = { summary: [] };
    await saveAndSeal("findings");
    await expect(load(scanDir)).rejects.toThrow("rootCause");
  });

  test("both readers preserve an empty unused revision for each non-revision target", async () => {
    const { scanDir, scan, saveAndSeal } = await editableContract();
    for (const kind of ["directory_snapshot", "git_worktree", "git_diff"]) {
      Object.assign(scan.target, { kind, revision: "" });
      await saveAndSeal("manifest");
      const result = finalize(scanDir);
      expect(result.status, result.error).toBe(0);
      expect((await load(scanDir)).manifest.scan.target).toMatchObject({
        kind,
        revision: "",
      });
    }
  });
  test.each(["rootCause", "root_cause"])(
    "reads legacy %s evidence references in both readers without rewriting the seal",
    async (section) => {
      const { scanDir, findings, findingsPath, saveAndSeal } =
        await editableContract();
      findings["findings"][0]["code_evidence"] = [
        { id: "synthetic-evidence", code: "handler()" },
      ];
      findings["findings"][0][section] = {
        summary: "Synthetic root cause.",
        evidenceRefs: [null, "synthetic-evidence", 3],
      };
      await saveAndSeal("findings");
      const bytes = await readFile(findingsPath);
      expect(pythonExport(scanDir)).toEqual(findings);
      const loaded = await load(scanDir);
      expect(loaded.findings.findings[0]?.[section as "rootCause"]).toEqual({
        summary: "Synthetic root cause.",
        evidenceRefs: ["synthetic-evidence"],
      });
      expect(await readFile(findingsPath)).toEqual(bytes);
    },
  );

  test("rejects duplicate sealed findings in both readers", async () => {
    const { scanDir, findings, saveAndSeal } = await editableContract();
    findings["findings"].push(structuredClone(findings["findings"][0]));
    await saveAndSeal("findings");
    await bothReject(scanDir, "duplicate finding");
  });

  test.each([
    ["title", "\u0085\u001c"],
    ["summary", " "],
    ["remediation", " "],
    ["confidence.rationale", " "],
    ["taxonomy.category", " "],
    ["provenance.source", " "],
    ["severity.scoringSystem", " "],
    ["severity.scoringSystem", undefined],
  ] as const)(
    "rejects missing required finding text %s %j",
    async (field, text) => {
      const { scanDir, finding, saveAndSeal } = await editableContract();
      finding["severity"]["score"] = 5;
      finding["severity"]["scoringSystem"] = "synthetic";
      const parts = field.split(".");
      const object = parts.length === 1 ? finding : finding[parts[0]!];
      object[parts.at(-1)!] = text;
      await saveAndSeal("findings");
      if (field === "title" || field === "severity.scoringSystem")
        await bothReject(scanDir, "non-empty string", field);
      else
        await expect(load(scanDir)).rejects.toThrow(
          `${field}: expected a non-empty string`,
        );
    },
  );

  test("the SDK and Python admit BOM-prefixed sealed documents containing legacy evidence", async () => {
    const scanDir = await copyExample();
    const evidence = {
      id: "legacy-reversed-end",
      code: "read(input)",
      path: "src/legacy.py",
      startLine: 48,
      endLine: 47,
    };
    const findingsPath = join(scanDir, "findings.json");
    const findings = await readJson(findingsPath);
    findings["findings"][0]["code_evidence"] = [evidence];
    await writeJson(findingsPath, findings);
    const saved = new Map<string, Buffer<ArrayBuffer>>();
    for (const name of [
      "findings.json",
      "coverage.json",
      "scan-manifest.json",
    ]) {
      if (name === "scan-manifest.json") await reseal(scanDir);
      const path = join(scanDir, name);
      const bytes = Buffer.concat([
        Buffer.from([0xef, 0xbb, 0xbf]),
        await readFile(path),
      ]);
      await writeFile(path, bytes);
      saved.set(path, bytes);
    }
    const exported = pythonExport(scanDir);
    const result = await runEvents(scanDir, completedEvents());
    expect(result.manifest.scan.id).toBe("scan_example_001");
    expect(result.findings.findings[0]).toMatchObject({
      findingId: exported.findings[0].findingId,
      code_evidence: [evidence],
    });
    for (const [path, bytes] of saved)
      expect(await readFile(path)).toEqual(bytes);
  });

  test("both readers reject noncanonical remote URLs", async () => {
    const { scanDir, scan, saveAndSeal } = await editableContract();
    for (const remote of [
      "https:example.com/repo",
      "https://example.com\\@evil.test/repo",
      ...["\\", "\t", "\u007f", "\u0085", "\u2028", "\u2029"].map(
        (char) => "https://example.test/repo" + char + "name",
      ),
    ]) {
      scan.target.remote = remote;
      await saveAndSeal("manifest");
      await bothReject(
        scanDir,
        remote.includes("@") ? "/scan/target/remote" : "canonical absolute URL",
        "remote",
      );
    }
  });
  test("honors cancellation during contract validation", async () => {
    const scanDir = await copyExample();
    const controller = new AbortController();
    controller.abort(new DOMException("canceled", "AbortError"));
    await expect(
      loadContract(scanDir, {
        pluginRoot: PLUGIN_ROOT,
        signal: controller.signal,
      }),
    ).rejects.toMatchObject({ name: "AbortError" });
  });

  test.skipIf(process.platform === "win32")(
    "reads through a linked parent, respecting scan permissions and refusing an insecure ancestor",
    async () => {
      const scanDir = await copyExample();
      const parent = dirname(scanDir);
      const alias = join(await temporaryDirectory(), "linked-parent");
      await symlink(parent, alias);
      await chmod(scanDir, 0o775);
      const contract = await load(join(alias, "scan"));
      expect(pythonExport(scanDir).scanId).toBe(contract.manifest.scan.id);
      expect((await lstat(scanDir)).mode & 0o777).toBe(0o775);
      await chmod(scanDir, 0o700);
      await chmod(parent, 0o777);
      try {
        await expect(load(scanDir)).rejects.toThrow("sticky bit");
      } finally {
        await chmod(parent, 0o700);
      }
    },
  );

  test("reads large, deeply nested documents and large, complex schemas beyond the old limits", async () => {
    const { scanDir, manifest, finding, saveAndSeal } =
      await editableContract();
    manifest["metadata"] = "x".repeat(16 * 1024 * 1024);
    let nested: unknown = "value";
    for (let depth = 0; depth < 258; depth++) nested = [nested];
    finding.extensions = { nested };
    await saveAndSeal("manifest", "findings");
    const pluginRoot = await temporaryDirectory("codex-security-schema-large-");
    await cp(join(PLUGIN_ROOT, "schemas"), join(pluginRoot, "schemas"), {
      recursive: true,
    });
    const path = join(pluginRoot, "schemas", "scan-manifest.schema.json");
    const schema = await readJson(path);
    schema["description"] = "x".repeat(4 * 1024 * 1024);
    schema["allOf"] = Array.from({ length: 129 }, () => ({ type: "object" }));
    await writeJson(path, schema);
    const loaded = await loadContract(scanDir, { pluginRoot });
    expect(loaded.manifest["metadata"]).toHaveLength(16 * 1024 * 1024);
    expect(loaded.findings.findings[0]?.extensions?.["nested"]).toEqual(nested);
  });
  test("does not expose attacker-controlled schema compilation errors", async () => {
    const pluginRoot = await temporaryDirectory(
      "codex-security-schema-compile-",
    );
    await mkdir(join(pluginRoot, "schemas"));
    const marker = "PRIVATE_SCHEMA_KEY";
    await writeJson(join(pluginRoot, "schemas", "scan-manifest.schema.json"), {
      type: "object",
      properties: {
        [marker]: { type: "not-a-valid-json-schema-type" },
      },
    });

    const loading = loadContract(await copyExample(), { pluginRoot });
    await expect(loading).rejects.toBeInstanceOf(ContractValidationError);
    await expect(loading).rejects.toThrow(
      /^scan-manifest\.schema\.json: invalid JSON Schema\.$/u,
    );
    await expect(
      loading.catch((error) => error.cause),
    ).resolves.toBeUndefined();
  });

  test("rejects changed sealed artifacts and duplicate paths", async () => {
    const scanDir = await copyExample();
    const findingsPath = join(scanDir, "findings.json");
    const findings = await readJson(findingsPath);
    findings["findings"][0]["title"] = "tampered";
    await writeJson(findingsPath, findings);
    await expect(load(scanDir)).rejects.toThrow("sealed artifact changed");

    const second = await copyExample();
    const manifestPath = join(second, "scan-manifest.json");
    const manifest = await readJson(manifestPath);
    manifest["scan"]["artifacts"].push({ ...manifest["scan"]["artifacts"][0] });
    await writeJson(manifestPath, manifest);
    await expect(
      loadContract(second, { pluginRoot: PLUGIN_ROOT }),
    ).rejects.toThrow("schema validation failed");
  });

  test("rejects unsafe Windows and traversal artifact paths", async () => {
    const scanDir = await copyExample();
    const path = join(scanDir, "scan-manifest.json");
    const manifest = await readJson(path);
    const invalidArtifact = {
      path: "",
      sha256: "0".repeat(64),
      mediaType: "text/plain",
    };
    manifest["scan"]["artifacts"].push(invalidArtifact);
    for (const unsafe of [
      "/escape",
      "D:/escape",
      "../escape",
      "artifacts/../escape",
      "artifacts\\escape",
      "artifacts/report?.json",
      "artifacts/report.json.",
      "artifacts/report.json ",
      "artifacts/CON.txt",
      " ",
      "\u00a0",
    ]) {
      invalidArtifact.path = unsafe;
      await writeJson(path, manifest);
      const rejected = load(scanDir);
      await expect(rejected).rejects.toBeInstanceOf(ContractValidationError);
      await expect(rejected).rejects.toThrow(
        /safe scan-relative POSIX path|schema validation failed \(pattern/u,
      );
    }
  });

  test("both readers preserve literal repository paths in scope, locations and code evidence", async () => {
    const { scanDir, scan, finding, coverage, saveAndSeal } =
      await editableContract();
    const paths = [
      "src/CON.py:fixture",
      "report:summary.py",
      "é:helper.ts",
      "./é:helper.ts",
      "./src//handler.py",
      "src/日本語 \u2028.py",
      " ",
      "\u00a0",
    ];
    scan.scope.includePaths = coverage["includePaths"] = paths;
    finding.locations = paths.map((path) => ({ path, startLine: 1 }));
    finding.codeEvidence = paths.map((path, index) => ({
      ...evidence,
      id: `source-${index}`,
      path,
    }));
    await saveAndSeal("manifest", "coverage", "findings");
    const contract = await load(scanDir);
    expect(contract.manifest.scan.scope.includePaths).toEqual(paths);
    for (const value of [
      contract.findings.findings[0],
      pythonExport(scanDir).findings[0],
    ]) {
      expect(value.locations).toEqual(finding.locations);
      expect(value.codeEvidence).toEqual(finding.codeEvidence);
    }
  });
  test("preserves accepted paths in sealed deferred coverage", async () => {
    const paths = [
      ".",
      "./",
      "././",
      "./src/./parser.ts",
      "src//parser.ts",
      "src/",
      "src:parser.ts",
      "src/a:b.py",
      "src/.hidden",
      "src/na\u00efve file.ts",
      "src/\u007fparser.ts",
      "src/\u2028parser.ts",
      "src/\u2029parser.ts",
      " ",
      "\u0085",
      "\ufeff",
    ];
    const { scanDir, coverage, coveragePath, saveAndSeal } =
      await editableContract();
    coverage["deferred"] = [
      { id: "review", reason: "Review is incomplete.", paths },
    ];
    await saveAndSeal("coverage");
    const sealedBytes = await readFile(coveragePath);

    const contract = await load(scanDir);
    expect(contract.review).toEqual({ excludedPaths: [], deferredCount: 1 });
    expect(await readFile(coveragePath)).toEqual(sealedBytes);
  });

  test("rejects unsafe paths in sealed deferred coverage", async () => {
    const { scanDir, coverage, saveAndSeal } = await editableContract();
    for (const path of [
      "",
      "../../outside.ts",
      "src/..",
      "/outside.ts",
      "//server/share",
      "C:/outside.ts",
      "c:outside.ts",
      "src\\outside.ts",
      "src/\0outside.ts",
      "src/outside.ts\n",
      "src/\u2028/../outside.ts",
    ]) {
      coverage["deferred"] = [
        { id: "earlier", reason: "Follow up.", paths: ["src/earlier.ts"] },
        {
          id: "review",
          reason: "Review is incomplete.",
          paths: ["src/valid.ts", path],
        },
      ];
      await saveAndSeal("coverage");

      await expect(load(scanDir)).rejects.toThrow(
        path === ""
          ? /coverage.*\/deferred\/1\/paths\/1/
          : "coverage.deferred[1].paths[1]: expected a safe repository-relative POSIX path.",
      );
    }
  });

  test("both readers require endLine to be at least startLine", async () => {
    const { scanDir, finding, saveAndSeal } = await editableContract();
    const location = finding.locations[0];
    location.endLine = location.startLine;
    await saveAndSeal("findings");
    expect((await load(scanDir)).findings.findings[0]?.locations[0]).toEqual(
      pythonExport(scanDir).findings[0].locations[0],
    );
    location.endLine--;
    await saveAndSeal("findings");
    await bothReject(
      scanDir,
      "endLine: expected an integer >= startLine",
      "endLine",
    );
  });

  test.each([
    ["findings.json.", "safe scan-relative POSIX path"],
    ["FINDINGS.json", "duplicate artifact path"],
  ])("rejects a sealed alias %s with identical bytes", async (path, reason) => {
    const { scanDir, scan, findingsPath, saveAndSeal } =
      await editableContract();
    await writeFile(join(scanDir, path), await readFile(findingsPath));
    scan.artifacts.push({ ...scan.artifacts[0], path });
    await saveAndSeal("manifest");
    await bothReject(
      scanDir,
      reason,
      path.endsWith(".") ? "relative POSIX path" : reason,
    );
  });

  test.each([
    ["2026-02-30T18:00:00Z", false],
    ["0000-01-01T00:00:00Z", false],
    ["1900-02-29T00:00:00Z", false],
    ["2026-01-01T24:00:00Z", false],
    ["2026-01-01T00:00:60Z", false],
    ["2026-01-01T00:00:00+24:00", false],
    ["2026-01-01T00:00Z", false],
    ["2026-05-31t18:09:00z", true],
    ["0001-01-01T00:00:00Z", true],
    ["2000-02-29T23:59:59.123456+23:59", true],
    ["2026-01-01T00:00:00Z\n", false],
  ] as const)("validates RFC 3339 timestamp %j", async (value, valid) => {
    const scanDir = await copyExample();
    const manifestPath = join(scanDir, "scan-manifest.json");
    const manifest = await readJson(manifestPath);
    manifest["scan"]["completedAt"] = value;
    await writeJson(manifestPath, manifest);
    const loaded = load(scanDir);
    if (valid) await expect(loaded).resolves.toBeDefined();
    else await expect(loaded).rejects.toThrow("date-time");
  });

  test("loads current and legacy manifests and keeps the original digest", async () => {
    const scanDir = await copyExample();
    const path = join(scanDir, "scan-manifest.json");
    const manifest = await readJson(path);
    for (const legacyValue of [
      undefined,
      "legacy timestamp unrelated to completion",
    ]) {
      if (legacyValue === undefined) delete manifest["scan"]["sealedAt"];
      else manifest["scan"]["sealedAt"] = legacyValue;
      await writeJson(path, manifest);
      const original = await readFile(path);
      const loaded = await load(scanDir);
      expect(loaded.manifest.scan.completedAt).toBe(
        manifest["scan"]["completedAt"],
      );
      expect(
        validatedFileDigests.get(loaded.manifest)?.get("scan-manifest.json"),
      ).toBe(sha256(original));
      expect(await readFile(path)).toEqual(original);
    }
    const findings = join(scanDir, "findings.json");
    await writeFile(
      findings,
      Buffer.concat([await readFile(findings), Buffer.from("\n")]),
    );
    await expect(load(scanDir)).rejects.toThrow("sealed artifact changed");
  });

  test("rejects invalid UTF-8 even inside a valid, sealed JSON string", async () => {
    const { scanDir, finding, findingsPath, saveAndSeal } =
      await editableContract();
    finding.title = "corrupted";
    await saveAndSeal("findings");
    const bytes = await readFile(findingsPath);
    const offset = bytes.indexOf("corrupted");
    expect(offset).toBeGreaterThan(0);
    bytes[offset] = 0xff;
    await writeFile(findingsPath, bytes);
    await reseal(scanDir);
    await expect(load(scanDir)).rejects.toThrow("unreadable JSON document");
  });

  test("both readers reject paths that escape or cannot name a file in code evidence", async () => {
    const { scanDir, finding, saveAndSeal } = await editableContract();
    for (const path of [
      "src/../../outside.py",
      "/outside.py",
      "C:/outside.py",
      "c:outside.py",
      "src\\outside.py",
      ".",
      "src/\0outside.py",
      "src/name\t.py",
    ]) {
      finding.codeEvidence = [{ ...evidence, path }];
      await saveAndSeal("findings");
      await bothReject(
        scanDir,
        "codeEvidence[0].path: expected a safe repository-relative POSIX path",
      );
    }
  });

  test("validates scope and finding paths even when they pass the schema", async () => {
    for (const [path, reason] of [
      ["../outside.ts", "safe repository-relative POSIX path"],
      ["src/name-\ud800.ts", "well-formed Unicode"],
    ] as const) {
      const { scanDir, scan, coverage, finding, saveAndSeal } =
        await editableContract();
      const original = finding.locations[0].path;
      finding.locations[0].path = path;
      await saveAndSeal("findings");
      await expect(load(scanDir)).rejects.toThrow(reason);
      finding.locations[0].path = original;
      scan.scope.includePaths = coverage["includePaths"] = [path];
      await saveAndSeal("manifest", "coverage", "findings");
      await expect(load(scanDir)).rejects.toThrow(reason);
    }
  });
  test("rejects invalid Unicode in sealed artifact and receipt paths", async () => {
    const path = "artifacts/bad-\ud800-name.txt";
    const { scanDir, scan, manifest, manifestPath, coverage, saveAndSeal } =
      await editableContract();
    scan.artifacts.push({
      path,
      sha256: "0".repeat(64),
      mediaType: "text/plain",
    });
    await writeJson(manifestPath, manifest);
    await expect(load(scanDir)).rejects.toThrow("well-formed Unicode");
    scan.artifacts.pop();
    coverage["surfaces"][0].receiptRefs = [path];
    await saveAndSeal("manifest", "coverage");
    await expect(load(scanDir)).rejects.toThrow("well-formed Unicode");
  });
  test("binds finding identity to its instance and Unicode target", async () => {
    const { scanDir, manifest, findings, saveAndSeal } =
      await editableContract();
    manifest["scan"]["target"]["targetId"] = "target_仓库_😀";
    const first = findings["findings"][0];
    const second = structuredClone(first);
    first["identity"]["instance"] = "first-sink";
    second["identity"]["instance"] = "second-sink";
    setFindingIdentity(manifest["scan"], first);
    setFindingIdentity(manifest["scan"], second);
    findings["findings"].push(second);
    await saveAndSeal("manifest", "findings");

    const loaded = await load(scanDir);
    expect(loaded.findings.findings).toHaveLength(2);
    expect(loaded.findings.findings[0]?.findingId).not.toBe(
      loaded.findings.findings[1]?.findingId,
    );
    second.identity.instance = "changed";
    await saveAndSeal("findings");
    await expect(load(scanDir)).rejects.toThrow("derived fingerprint identity");
  });

  test("validates the scan mode and review exclusions in the manifest", async () => {
    const { scanDir, scan, manifest, manifestPath } = await editableContract();
    scan.mode = "unknown";
    await writeJson(manifestPath, manifest);
    await expect(load(scanDir)).rejects.toThrow("/scan/mode");

    scan.mode = "repository";
    scan.review = { excludedPaths: [42] };
    await writeJson(manifestPath, manifest);
    await expect(load(scanDir)).rejects.toThrow("/scan/review/excludedPaths/0");
  });

  test("identifies null and absent schema members", async () => {
    const { scanDir, finding, saveAndSeal } = await editableContract();
    finding.severity.level = null;
    await saveAndSeal("findings");
    await expect(load(scanDir)).rejects.toThrow("/findings/0/severity/level");
    delete finding.severity.level;
    await saveAndSeal("findings");
    await expect(load(scanDir)).rejects.toThrow("required property 'level'");
  });

  test("identifies unsafe integer and non-finite numbers before typing the contract", async () => {
    const { scanDir, finding, findings, findingsPath } =
      await editableContract();
    const marker = 'evidence/"~\n';
    finding.extensions = { [marker]: { overflow: "VALUE" } };
    for (const [literal, reason] of [
      ["9007199254740993", "unsafe integer-valued"],
      ["1e400", "non-finite"],
    ]) {
      await writeFile(
        findingsPath,
        JSON.stringify(findings).replace('"VALUE"', literal!),
      );
      await reseal(scanDir);
      await expect(load(scanDir)).rejects.toThrow(
        `["extensions"][${JSON.stringify(marker)}]["overflow"]: ${reason} JSON numbers`,
      );
    }
  });

  test("requires regular files for derived writeup and hardening reports", async () => {
    const { scanDir, scan, finding, saveAndSeal } = await editableContract();
    const reportPath = "findings/report/report.md",
      portfolioPath = "hardening/hardening.md";
    scan.hardening = { portfolioPath };
    finding.writeup = { reportPath };
    const paths = [
      [reportPath, "writeup.reportPath"],
      [portfolioPath, "hardening.portfolioPath"],
    ] as const;
    for (const [path] of paths) {
      await mkdir(dirname(join(scanDir, path)), { recursive: true });
      await writeFile(join(scanDir, path), "report\n");
    }
    await saveAndSeal("manifest", "findings");
    expect((await load(scanDir)).manifest.scan.hardening).toEqual({
      portfolioPath,
    });
    for (const [path, field] of paths) {
      const referenced = join(scanDir, path),
        original = referenced + ".original";
      await rename(referenced, original);
      await expect(load(scanDir)).rejects.toThrow(field);
      if (process.platform !== "win32") {
        await symlink(original, referenced);
        await expect(load(scanDir)).rejects.toThrow(field);
      }
      await rename(original, referenced);
    }
  });

  test("accepts nonempty whitespace fields where only schema minLength applies, preserving required text", async () => {
    const { scanDir, scan, finding, coverage, saveAndSeal } =
      await editableContract();
    scan.scope.summary = "\u0085";
    scan.scope.artifactsReviewed = [" "];
    scan.threatModel = { summary: " ", assets: [" "] };
    Object.assign(finding, {
      title: "\ufeff",
      summary: "  Synthetic required text. \n",
      codeEvidence: [{ ...evidence, path: " ", label: " " }],
      rootCause: { summary: " ", code: " " },
      remediationTests: [" "],
      extensions: { candidateId: " " },
    });
    finding.severity.vector = " ";
    finding.locations[0].role = " ";
    Object.assign(coverage["surfaces"][0], { notes: " ", riskArea: " " });
    Object.assign(coverage, {
      explicitExclusions: [{ pattern: " ", reason: "ok" }],
      completeness: "partial",
      deferred: [{ id: " ", reason: "ok" }],
      openQuestions: [{ question: " " }],
    });
    await saveAndSeal("manifest", "findings", "coverage");
    expect((await load(scanDir)).findings.findings[0]).toEqual(finding);
    expect(pythonExport(scanDir).findings[0]).toEqual(finding);
  });

  test("binds Git-backed repository scans to a known revision and accepts revisionless directories", async () => {
    const { scanDir, scan, coverage, saveAndSeal } = await editableContract();
    const repository = {
      ...expectation({ kind: "repository", paths: [] }),
      repositoryRevision: null,
    };
    const otherRevision = {
      ...repository,
      repositoryRevision: "different-revision",
    };
    expect(
      (await load(scanDir, repository)).manifest.scan.target.revision,
    ).toBe(scan.target.revision);
    await expect(load(scanDir, otherRevision)).rejects.toThrow(
      "Scan target revision does not match the repository.",
    );
    scan.target.kind = "git_diff";
    await saveAndSeal("manifest");
    await expect(load(scanDir, repository)).rejects.toThrow(
      "Repository scan manifest target must not be git_diff.",
    );
    scan.target.kind = "directory_snapshot";
    delete scan.target.revision;
    delete scan.target.remote;
    coverage["inventoryStrategy"] = "directory";
    await saveAndSeal("manifest", "coverage");
    for (const requested of [repository, otherRevision])
      expect((await load(scanDir, requested)).manifest.scan.target.kind).toBe(
        "directory_snapshot",
      );
  });
  test("binds requested path scope, mode, and plugin version", async () => {
    const { scanDir, manifest, coverage, saveAndSeal } =
      await editableContract();
    manifest["scan"]["scope"]["includePaths"] = ["src"];
    coverage["mode"] = "scoped_path";
    coverage["inventoryStrategy"] = "scoped_path";
    coverage["includePaths"] = ["src"];
    await saveAndSeal("manifest", "coverage");

    const target: NormalizedTarget = { kind: "paths", paths: ["src"] };
    expect((await load(scanDir, expectation(target))).mode).toBe("scoped_path");
    await expect(
      load(scanDir, expectation({ kind: "repository", paths: [] })),
    ).rejects.toThrow("Coverage mode");
    await expect(
      load(scanDir, expectation({ kind: "paths", paths: ["packages/auth"] })),
    ).rejects.toThrow("include paths");
    await expect(
      load(scanDir, { ...expectation(target), pluginVersion: "9.9.9" }),
    ).rejects.toThrow("producer version");
  });
});

for (const sourceWorkerId of [
  "",
  " ",
  "worker-a",
  { worker: "synthetic-worker" },
  ["synthetic-worker"],
  null,
]) {
  test(`loads sealed v1 coverage with historical owner metadata ${JSON.stringify(sourceWorkerId)}`, async () => {
    const scanDir = await copyExample();
    const coverage = await readJson(join(scanDir, "coverage.json"));
    coverage["surfaces"][0]["sourceWorkerId"] = sourceWorkerId;
    coverage["completeness"] = "partial";
    coverage["deferred"] = [
      {
        id: "historical-review",
        candidateId: "historical-candidate",
        reason: "Historical saved review remains pending.",
        sourceWorkerId,
        surfaceIds: [coverage["surfaces"][0]["id"]],
      },
    ];
    await writeJson(join(scanDir, "coverage.json"), coverage);
    await reseal(scanDir);
    const original = await readFile(join(scanDir, "coverage.json"));
    const loaded = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
    const pythonPending = runPythonJsonProbe(
      "import json,sys; sys.path.insert(0,sys.argv[1]); from candidate_identity import unresolved_candidates; value=json.loads(sys.argv[2]); print(json.dumps(unresolved_candidates(value['coverage'],value['findings'])))",
      { coverage, findings: loaded.findings.findings },
    ) as DeferredCoverage[];
    const result = new ScanResult({
      ...loaded,
      scanDir,
      threadId: "saved-thread",
      turnResult: {},
    });
    expect(result.unresolvedCandidates).toEqual(pythonPending);
    expect(result.toJSON()).toMatchObject({
      unresolvedCandidateCount: (pythonPending as unknown[]).length,
    });
    expect(pythonExport(scanDir).findings).toEqual(loaded.findings.findings);
    expect(await readFile(join(scanDir, "coverage.json"))).toEqual(original);
  });
}

for (const candidate of [
  null,
  "Historical annotation.",
  ["Historical trace."],
  {},
  { evidence: "Opaque historical evidence." },
]) {
  test(`loads sealed v1 deferred historical candidate extension ${JSON.stringify(candidate)}`, async () => {
    const scanDir = await copyExample();
    const coverage = await readJson(join(scanDir, "coverage.json"));
    coverage["completeness"] = "partial";
    const deferred: DeferredCoverage = {
      id: "historical-proof",
      candidateId: "historical-candidate",
      reason: "The historical proof gap remains.",
      candidate,
      surfaceIds: [coverage["surfaces"][0]["id"]],
    };
    coverage["deferred"] = [deferred];
    await writeJson(join(scanDir, "coverage.json"), coverage);
    await reseal(scanDir);
    const original = await readFile(join(scanDir, "coverage.json"));
    const loaded = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
    expect(loaded.review.unresolvedCandidates?.[0]?.candidate).toEqual(
      candidate,
    );
    expect(pythonExport(scanDir).findings).toEqual(loaded.findings.findings);
    expect(await readFile(join(scanDir, "coverage.json"))).toEqual(original);
  });
}

for (const candidateId of [
  null,
  false,
  0,
  {},
  ["historical"],
  "",
  " ",
  "review/auth",
]) {
  test(`loads sealed coverage with generic candidateId metadata ${JSON.stringify(candidateId)}`, async () => {
    const scanDir = await copyExample();
    const coverage = await readJson(join(scanDir, "coverage.json"));
    coverage["surfaces"][0]["candidateId"] = candidateId;
    coverage["completeness"] = "partial";
    coverage["deferred"] = [
      {
        id: "historical-review",
        candidateId,
        reason: "Independent review remains.",
      },
    ];
    await writeJson(join(scanDir, "coverage.json"), coverage);
    await reseal(scanDir);
    const original = await readFile(join(scanDir, "coverage.json"));
    const loaded = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
    expect(
      loaded.review.unresolvedCandidates?.map((row) => row.candidateId) ?? [],
    ).toEqual(
      typeof candidateId === "string" && candidateId.trim()
        ? [candidateId]
        : [],
    );
    expect(pythonExport(scanDir).findings).toEqual(loaded.findings.findings);
    expect(await readFile(join(scanDir, "coverage.json"))).toEqual(original);
  });
}

for (const receiptRefs of [
  ["artifacts/proof.bin"],
  ["artifacts/missing.bin"],
  { opaque: true },
  [7, { opaque: true }],
]) {
  test(
    "preserves legacy exclusion metadata across sealed readers: " +
      JSON.stringify(receiptRefs),
    async () => {
      const scanDir = await copyExample();
      const coverage = await readJson(join(scanDir, "coverage.json"));
      delete coverage["receiptSealVersion"];
      const reason = "Legacy candidate proof gap remains unanswered.";
      coverage["surfaces"] = [];
      coverage["completeness"] = "partial";
      coverage["deferred"] = [
        { id: "legacy-gap", candidateId: "legacy-candidate", reason },
        {
          id: "second-gap",
          candidateId: "legacy-candidate",
          reason: "Another observation.",
        },
      ];
      coverage["explicitExclusions"] = [
        {
          pattern: "src/extract.py",
          reason: "Opaque historical decision.",
          id: { opaque: 7 },
          candidateId: "legacy-candidate",
          disposition: "rejected",
          receiptRefs,
        },
      ];
      await writeJson(join(scanDir, "coverage.json"), coverage);
      await mkdir(join(scanDir, "artifacts"), { recursive: true });
      await writeFile(
        join(scanDir, "artifacts/proof.bin"),
        "Synthetic legacy proof",
      );
      await reseal(scanDir);
      const names = ["scan-manifest.json", "coverage.json", "findings.json"];
      const original = await Promise.all(
        names.map((name) => readFile(join(scanDir, name))),
      );
      const loaded = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
      const result = new ScanResult({
        ...loaded,
        scanDir,
        threadId: "saved-thread",
        turnResult: {},
      });
      expect(loaded.review.unresolvedCandidates).toEqual(coverage["deferred"]);
      expect(result.unresolvedCandidates).toEqual([coverage["deferred"][0]]);
      const replay = runPython(
        process.env["PYTHON"] ?? Bun.which("python3") ?? "python",
        [
          join(PLUGIN_ROOT, "scripts", "finalize_scan_contract.py"),
          "--scan-dir",
          scanDir,
        ],
      );
      expect(replay.exitCode, new TextDecoder().decode(replay.stderr)).toBe(0);
      expect(await readFile(join(scanDir, "report.md"), "utf8")).toContain(
        reason,
      );
      pythonExport(scanDir);
      expect(
        await Promise.all(names.map((name) => readFile(join(scanDir, name)))),
      ).toEqual(original);
    },
  );
}

test.each([
  { receiptRefs: ["artifacts/opaque.bin"] },
  { receiptRefs: { opaque: true } },
])(
  "loads current generic exclusion receipt metadata without treating it as proof: %p",
  async ({ receiptRefs }) => {
    const scanDir = await copyExample();
    const coverage = await readJson(join(scanDir, "coverage.json"));
    const exclusion = {
      pattern: "src/generated.ts",
      reason: "Synthetic scope exclusion.",
      receiptRefs,
    };
    coverage["receiptSealVersion"] = 1;
    coverage["explicitExclusions"] = [exclusion];
    await writeJson(join(scanDir, "coverage.json"), coverage);
    await reseal(scanDir);
    const original = await readFile(join(scanDir, "coverage.json"));
    const loaded = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
    expect(loaded.review.excludedPaths).toEqual([exclusion.pattern]);
    expect(await readFile(join(scanDir, "coverage.json"))).toEqual(original);
  },
);

for (const change of ["inventory", "bytes"]) {
  test(
    "new exclusion receipts remain sealed across readers after " +
      change +
      " changes",
    async () => {
      const scanDir = await copyExample();
      const manifest = await readJson(join(scanDir, "scan-manifest.json"));
      delete manifest["scan"]["sealedAt"];
      delete manifest["scan"]["artifacts"];
      await writeJson(join(scanDir, "scan-manifest.json"), manifest);
      const coverage = await readJson(join(scanDir, "coverage.json"));
      coverage["surfaces"] = [];
      coverage["completeness"] = "partial";
      coverage["deferred"] = [
        {
          id: "gap",
          candidateId: "reviewed",
          sourceWorkerId: "reviewer",
          reason: "Saved proof gap.",
        },
      ];
      coverage["explicitExclusions"] = [
        {
          pattern: "src/extract.py",
          reason: "Reviewed candidate.",
          candidateId: "reviewed",
          provenance: { workerId: "reviewer", candidateId: null },
          disposition: "rejected",
          receiptRefs: ["artifacts/proof.bin"],
        },
      ];
      await writeJson(join(scanDir, "coverage.json"), coverage);
      await mkdir(join(scanDir, "artifacts"), { recursive: true });
      await writeFile(
        join(scanDir, "artifacts/proof.bin"),
        Buffer.from([0, 255, 128]),
      );
      const sealed = runPython(
        process.env["PYTHON"] ?? Bun.which("python3") ?? "python",
        [
          join(PLUGIN_ROOT, "scripts", "finalize_scan_contract.py"),
          "--scan-dir",
          scanDir,
        ],
      );
      expect(sealed.exitCode, new TextDecoder().decode(sealed.stderr)).toBe(0);
      const loaded = await loadContract(scanDir, { pluginRoot: PLUGIN_ROOT });
      expect(
        (await readJson(join(scanDir, "coverage.json")))["receiptSealVersion"],
      ).toBe(1);
      const result = new ScanResult({
        ...loaded,
        scanDir,
        threadId: "saved-thread",
        turnResult: {},
      });
      expect(result.unresolvedCandidates).toEqual([]);
      if (change === "inventory") {
        const changed = await readJson(join(scanDir, "scan-manifest.json"));
        changed["scan"]["artifacts"] = changed["scan"]["artifacts"].filter(
          (artifact: { path: string }) =>
            artifact.path !== "artifacts/proof.bin",
        );
        await writeJson(join(scanDir, "scan-manifest.json"), changed);
      } else {
        await writeFile(join(scanDir, "artifacts/proof.bin"), "Changed proof");
      }
      await expect(
        loadContract(scanDir, { pluginRoot: PLUGIN_ROOT }),
      ).rejects.toThrow();
      expect(finalize(scanDir, "--export-format", "json").status).not.toBe(0);
    },
  );
}
