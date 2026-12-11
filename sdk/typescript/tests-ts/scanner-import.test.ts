import { expect, test } from "bun:test";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  hasSarifExternalPropertyReferences,
  parseJsonOrJsonl,
  readScannerJson,
  readScannerText,
  relativePath,
  sarifRunContextSelector,
  validateSarifRun,
} from "../src/scanner-import.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

test("scanner readers detect gzip by content and preserve BOM handling", async () => {
  await using root = await scopedTemporaryDirectory("scanner-report-");
  const path = join(root.path, "report");
  await writeFile(path, gzipSync('\uFEFF\uFEFF"λ"'));
  expect(await readScannerText(path)).toBe('\uFEFF"λ"');
  expect(await readScannerJson(path)).toBe("λ");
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
  const tool = {
    extensions: [{ guid: componentGuid, notifications: [descriptor] }],
  };
  const toolComponent = { guid: componentGuid.toUpperCase() };
  const notice = { message: { text: "missing coverage" } };
  const invocation = (ref: object, level?: string) => ({
    executionSuccessful: true,
    toolConfigurationNotifications: [
      { ...notice, level, descriptor: { ...ref, toolComponent } },
    ],
  });
  for (const ref of [
    { index: 0 },
    { id: "coverage" },
    { guid: guid.toUpperCase() },
  ])
    expect(() =>
      validateSarifRun({ tool, invocations: [invocation(ref)] }, "Snyk"),
    ).toThrow("missing coverage");
  const ref = { index: 0, toolComponent: { index: 0 } };
  const configuration = { level: "warning" };
  const check = (level?: string) => {
    const converted = {
      ...invocation({ id: "coverage" }, level),
      notificationConfigurationOverrides: [{ descriptor: ref, configuration }],
    };
    validateSarifRun({ conversion: { tool, invocation: converted } }, "Snyk");
  };
  check();
  expect(() => check("error")).toThrow("missing coverage");
  configuration.level = "error";
  descriptor.defaultConfiguration.level = "note";
  expect(() => check()).toThrow("missing coverage");
});

test("SARIF resolves named components only when the supplied identifiers agree", () => {
  const name = "coverage-pack";
  const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const id = "coverage";
  const error = { id, defaultConfiguration: { level: "error" } };
  const driver = { name: "scanner", notifications: [{ id }] };
  const pack = { name, notifications: [error] };
  const warning = { name, guid, notifications: [{ id }] };
  function check(extensions: object[], toolComponent?: object, level?: string) {
    const notice = {
      message: { text: "missing coverage" },
      descriptor: { id, toolComponent },
      level,
    };
    const invocation = {
      executionSuccessful: true,
      toolConfigurationNotifications: [notice],
    };
    validateSarifRun(
      { tool: { driver, extensions }, invocations: [invocation], results: [] },
      "Snyk",
    );
  }
  expect(() => check([pack], { name })).toThrow("scan error notifications");
  for (const extensions of [[], [pack, warning], [warning, pack]]) {
    expect(() => check(extensions, { name })).toThrow("cannot resolve");
  }
  const sameAsDriver = { ...pack, name: driver.name };
  check([sameAsDriver]);
  expect(() => check([sameAsDriver], { name: driver.name })).toThrow(
    "cannot resolve",
  );
  check([pack, warning], { name, index: 1 });
  check([pack, warning], { name, guid: guid.toUpperCase() });
  check([], { name }, "warning");
  expect(() => check([], { name }, "error")).toThrow("missing coverage");
  for (const component of [
    { name: driver.name, index: 0 },
    { name: driver.name, guid },
    { index: 0, guid: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff" },
  ]) {
    expect(() => check([warning], component)).toThrow("cannot resolve");
  }
});

test("SARIF rejects ambiguous notification IDs and inconsistent overrides", () => {
  const name = "coverage-pack";
  const id = "coverage";
  const descriptor = { id, toolComponent: { name } };
  function check(notifications: object[], override: object, level?: string) {
    const tool = { extensions: [{ name, notifications }] };
    const invocation = {
      executionSuccessful: true,
      toolConfigurationNotifications: [
        { descriptor, message: { text: "missing coverage" }, level },
      ],
      notificationConfigurationOverrides: [
        { descriptor: override, configuration: { level: "error" } },
      ],
    };
    validateSarifRun({ tool, invocations: [invocation] }, "Endor");
  }
  const indexed = { index: 0, toolComponent: { index: 0 } };
  expect(() => check([{ id }], indexed)).toThrow("missing coverage");
  expect(() => check([{ id }, { id }], indexed)).toThrow("cannot resolve");
  const conflict = { ...indexed, id: "other" };
  expect(() => check([{ id }], conflict)).toThrow("cannot resolve");
  check([{ id }], conflict, "warning");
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
  expect(() => check(true, [{ descriptor: "coverage" }])).toThrow(
    "must be an object",
  );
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

test("empty lists and property bags do not externalize SARIF data", () => {
  const inline = {
    artifacts: [],
    results: [],
    properties: { producer: "example" },
  };
  expect(hasSarifExternalPropertyReferences(inline)).toBe(false);
  const external = { location: { uri: "results.sarif" } };
  expect(
    hasSarifExternalPropertyReferences({ ...inline, results: [external] }),
  ).toBe(true);
  expect(
    hasSarifExternalPropertyReferences({
      ...inline,
      externalizedProperties: external,
    }),
  ).toBe(true);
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
