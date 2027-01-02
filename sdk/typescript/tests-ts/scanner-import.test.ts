import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  parseJsonOrJsonl,
  readScannerJson,
  readScannerText,
  relativePath,
  sarifRunContextSelector,
  validateSarifRun,
} from "../src/scanner-import.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";
import { normalizeGitHubCodeScanningAlerts } from "../src/github-findings.js";
import { normalizeGrypeFindings } from "../src/grype-findings.js";
import { normalizeOpenGrepFindings } from "../src/opengrep-findings.js";
import { normalizeWizJson } from "../src/wiz-findings.js";
import { importedAlert } from "./support/github-import-fixtures.js";
import { opengrepJson } from "./support/opengrep-import-fixtures.js";

test("readers with custom row exclusions stop when retaining evidence exhausts the stack", () => {
  const overflow = new RangeError("Maximum call stack size exceeded");
  const nested = {
    get value() {
      throw overflow;
    },
  };
  const alert = { ...importedAlert("refs/heads/other"), nested };
  expect(() =>
    normalizeGitHubCodeScanningAlerts([importedAlert(), alert], "local"),
  ).toThrow(overflow);

  const match = { artifact: { name: "pkg" }, vulnerability: { id: "CVE-1" } };
  const matches = [match, { ...match, nested }];
  expect(() => normalizeGrypeFindings({ matches })).toThrow(overflow);

  const evidence = { title: "Synthetic", severity: "high" };
  const rows = [
    { source_finding_id: "first", evidence },
    {
      source_finding_id: "second",
      evidence: { ...evidence, source_data: { nested } },
    },
  ];
  expect(() => normalizeWizJson(rows, "local")).toThrow(overflow);

  const input = opengrepJson();
  const other = { ...input.results[0]!, check_id: "example.other", nested };
  input.results.push(other);
  const options = { sourceRepositoryUrl: "https://github.com/example/project" };
  expect(() => normalizeOpenGrepFindings(input, options, "local")).toThrow(
    overflow,
  );
});

test("scanner readers detect gzip by content and preserve BOM handling", async () => {
  await using root = await scopedTemporaryDirectory("scanner-report-");
  const path = join(root.path, "report");
  await writeFile(path, gzipSync('\uFEFF\uFEFF"λ"'));
  expect(await readScannerText(path)).toBe('\uFEFF"λ"');
  expect(await readScannerJson(path)).toBe("λ");
});

test("scanner readers accept UTF-16 reports with a byte order mark", async () => {
  await using root = await scopedTemporaryDirectory("scanner-report-");
  const path = join(root.path, "report.json");
  const little = Buffer.from('\uFEFF{"title":"λ"}\r\n', "utf16le");
  const big = Buffer.from(little).swap16();
  for (const bytes of [little, big, gzipSync(little)]) {
    await writeFile(path, bytes);
    expect(await readScannerJson(path)).toEqual({ title: "λ" });
    expect(await readScannerText(path)).toBe('{"title":"λ"}\r\n');
  }
  await writeFile(path, little.subarray(0, -1));
  await expect(readScannerJson(path)).rejects.toThrow("not valid UTF-16LE");
});

test("distinguishes unreadable bytes from decoding and JSON errors", async () => {
  await using root = await scopedTemporaryDirectory("scanner-report-");
  const path = join(root.path, "report");
  await expect(readScannerJson(path)).rejects.toMatchObject({ code: "ENOENT" });
  await writeFile(path, Uint8Array.of(0x1f, 0x8b));
  await expect(readScannerJson(path)).rejects.toMatchObject({
    code: "Z_BUF_ERROR",
  });
  function parserMessage(parse: () => unknown) {
    try {
      parse();
    } catch (error) {
      if (error instanceof Error) return error.message;
      throw error;
    }
    throw new Error("Expected the native parser to reject the fixture");
  }
  const invalid = Uint8Array.of(0xff);
  const decoding = parserMessage(() =>
    new TextDecoder("utf-8", { fatal: true }).decode(invalid),
  );
  await writeFile(path, gzipSync(invalid));
  await expect(readScannerText(path)).rejects.toBeInstanceOf(TypeError);
  await expect(readScannerJson(path)).rejects.toMatchObject({
    name: "CodexSecurityError",
    message: expect.stringContaining(`not valid UTF-8. ${decoding}`),
    cause: expect.any(TypeError),
  });
  const report = '{\n  "findings": [\n    {"id": }\n  ]\n}';
  const message = parserMessage(() => JSON.parse(report));
  await writeFile(path, report);
  await expect(readScannerJson(path)).rejects.toMatchObject({
    name: "CodexSecurityError",
    message: expect.stringContaining(`could not be parsed. ${message}`),
    cause: expect.any(SyntaxError),
  });
  expect(() => parseJsonOrJsonl(report)).toThrow(message);
});

test("only Semgrep scanner execution warnings indicate a scan failure", () => {
  const warning = {
    level: "warning",
    message: { text: "incomplete coverage" },
  };
  const invocation = {
    executionSuccessful: true,
    toolExecutionNotifications: [warning],
  };
  validateSarifRun({ invocations: [invocation] }, "Snyk");
  validateSarifRun(
    {
      conversion: { invocation },
      invocations: [
        {
          executionSuccessful: true,
          toolConfigurationNotifications: [warning],
        },
      ],
    },
    "Semgrep",
  );
  expect(() =>
    validateSarifRun({ invocations: [invocation] }, "Semgrep"),
  ).toThrow("incomplete coverage");
});

test("SARIF resolves extension descriptors by index, ID and GUID before applying overrides", () => {
  const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const componentGuid = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
  const descriptor = {
    id: "coverage",
    guid,
    defaultConfiguration: { level: "error" },
  };
  const name = "coverage-pack";
  const driver = { name: "scanner", notifications: [{ id: descriptor.id }] };
  const tool = {
    driver,
    extensions: [{ name, guid: componentGuid, notifications: [descriptor] }],
  };
  const toolComponent = { guid: componentGuid.toUpperCase() };
  const notice = { message: { text: "missing coverage" } };
  const invocation = (ref: object, level?: string) => ({
    executionSuccessful: true,
    toolConfigurationNotifications: [
      { ...notice, level, descriptor: { toolComponent, ...ref } },
    ],
  });
  for (const ref of [
    { index: 0 },
    { id: "coverage" },
    { guid: guid.toUpperCase() },
    { index: 0, toolComponent: { index: 0, name } },
  ])
    expect(() =>
      validateSarifRun({ tool, invocations: [invocation(ref)] }, "Snyk"),
    ).toThrow("missing coverage");
  const named = (level?: string) => {
    const entry = invocation(
      { id: descriptor.id, toolComponent: { name } },
      level,
    );
    validateSarifRun({ tool, invocations: [entry] }, "Snyk");
  };
  expect(() => named()).toThrow("component name");
  named("warning");
  const ref = { index: 0, toolComponent: { index: 0, name } };
  const configuration = { level: "warning" };
  const check = (level?: string) => {
    const converted = {
      ...invocation({ id: "coverage" }, level),
      notificationConfigurationOverrides: [{ descriptor: ref, configuration }],
    };
    validateSarifRun({ conversion: { tool, invocation: converted } }, "Snyk");
  };
  check();
  ref.toolComponent.name = driver.name;
  expect(() => check()).toThrow("component name");
  check("warning");
  ref.toolComponent.name = name;
  driver.name = name;
  named();
  expect(() => check("error")).toThrow("missing coverage");
  configuration.level = "error";
  descriptor.defaultConfiguration.level = "note";
  expect(() => check()).toThrow("missing coverage");
});

test("malformed SARIF invocations cannot hide a scanner error", () => {
  const check = (
    executionSuccessful: unknown,
    toolConfigurationNotifications?: unknown,
  ) =>
    validateSarifRun(
      {
        invocations: [{ executionSuccessful, toolConfigurationNotifications }],
      },
      "Endor",
    );
  expect(() => check("false")).toThrow("executionSuccessful must be a boolean");
  expect(() => check(true, { level: "error" })).toThrow("must be an array");
  expect(() => check(true, [null])).toThrow("must be an object");
});

test("SARIF validates converter failures separately from scanner invocations", () => {
  const failed = { executionSuccessful: false };
  const error = {
    id: "converter-failure",
    defaultConfiguration: { level: "error" },
  };
  const tool = { driver: { notifications: [error] } };
  const invocation = {
    executionSuccessful: true,
    toolExecutionNotifications: [
      { descriptor: { id: error.id }, message: { text: "conversion failure" } },
    ],
  };
  const check = (conversion: object) =>
    validateSarifRun({ tool, conversion }, "Semgrep");
  check({ invocation });
  expect(() => check({ tool, invocation })).toThrow("conversion failure");
  expect(() => check({ invocation: failed })).toThrow(
    "unsuccessful invocation",
  );
  expect(() => check({ invocation: { ...invocation, ...failed } })).toThrow(
    "conversion failure",
  );
});

test("scanner repository paths retain colons outside Windows drive prefixes", () => {
  expect(relativePath("schema:prod.json")).toBe("schema:prod.json");
  expect(relativePath("src/schema:prod.ts")).toBe("src/schema:prod.ts");
  for (const path of [
    "C:\\project\\source.ts",
    "C:source.ts",
    "/source.ts",
    "../source.ts",
  ])
    expect(relativePath(path)).toBeNull();
});

test("SARIF taxonomy links cannot mask external rules, results or properties", () => {
  const inline = {
    artifacts: [],
    results: [],
    taxonomies: [{ location: { uri: "https://example.com/CWE.sarif" } }],
    properties: { producer: "example" },
  };
  const validate = (externalPropertyFileReferences: object) =>
    validateSarifRun({ externalPropertyFileReferences }, "scanner");
  validate(inline);
  const external = { location: { uri: "external.sarif" } };
  for (const refs of [
    { driver: external },
    { extensions: [external] },
    { results: [external] },
    { externalizedProperties: external },
  ])
    expect(() => validate({ ...inline, ...refs })).toThrow("self-contained");
});

const artifacts = [
  { location: { uri: "other.ts" } },
  { location: { uri: "src/main.ts" }, contents: { text: "original source" } },
];
const select = sarifRunContextSelector({ artifacts });
const location = (artifactLocation: object) => ({
  physicalLocation: { artifactLocation },
});

test("omits unrelated inventory from a direct result without losing it for later results", () => {
  const versionControlProvenance = [
    { repositoryUri: "https://github.com/example/project" },
  ];
  const select = sarifRunContextSelector({
    artifacts,
    versionControlProvenance,
  });
  expect(
    select({
      properties: { artifactLocation: { index: 0 } },
      locations: [location({ uri: "unrelated.ts" })],
    }),
  ).toEqual({ versionControlProvenance });
  expect(select({ locations: [location({ uri: "src/main.ts" })] })).toEqual({
    versionControlProvenance,
    artifacts,
  });
});

test("retains original artifact indexes in nested evidence and run context", () => {
  const ref = { index: 1 };
  for (const evidence of [
    { analysisTarget: { index: 0 } },
    { fixes: [{ artifactChanges: [{ artifactLocation: ref }] }] },
    { message: { markdown: "See [artifact](SARIF:/runs/0/artifacts/1)." } },
  ])
    expect(select(evidence)["artifacts"]).toEqual(artifacts);
  for (const context of [
    { invocations: [{ executableLocation: ref }] },
    { originalUriBaseIds: { SOURCE: ref } },
    { tool: { driver: { locations: [ref] } } },
  ])
    expect(
      sarifRunContextSelector({ ...context, artifacts })({})["artifacts"],
    ).toEqual(artifacts);
});

test("keeps an artifact referenced at the end of a wide SARIF response file list", () => {
  const responseFiles = Array<{ uri: string }>(1_000_000).fill({
    uri: "unrelated.ts",
  });
  responseFiles.push({ uri: "src/main.ts" });
  const invocation = { executionSuccessful: true, responseFiles };
  const selectRun = sarifRunContextSelector({
    artifacts,
    invocations: [invocation],
  });
  expect(selectRun({})["artifacts"]).toBe(artifacts);
});

test("retains inventory when URI resolution could identify a source artifact", () => {
  const plain = { uri: "src/main.ts" };
  for (const [result, artifact] of [
    [{ uri: "src/%6dain.ts" }, plain],
    [plain, { uri: "./src/main.ts" }],
    [plain, { uri: "src/../src/main.ts" }],
    [{ uri: "file:///source/main.ts" }, plain],
    [{ uri: "main.ts", uriBaseId: "SOURCE" }, plain],
  ] as const) {
    const context = {
      artifacts: [{ location: artifact, contents: { text: "evidence" } }],
    };
    expect(
      sarifRunContextSelector(context)({ locations: [location(result)] }),
    ).toEqual(context);
  }
  const mixed = {
    originalUriBaseIds: { SOURCE: { uri: "src/" } },
    artifacts: [
      { location: { uri: "main.ts", uriBaseId: "SOURCE" } },
      { location: { uri: "other.ts" } },
    ],
  };
  expect(
    sarifRunContextSelector(mixed)({
      locations: [location({ uri: "src/main.ts" })],
    }),
  ).toEqual(mixed);
});
