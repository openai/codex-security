import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { protocolHost } from "./support/protocol-host.js";
import { runCommand } from "./support/shell.js";
import { createSeverityDiagnostics } from "../src/classify-severity-diagnostics.js";
import { runHostRecordsProtocol } from "../src/host-records-protocol.js";

const timestamp = 1_700_000_000_000;
const original = (code: string, ordinal?: number) =>
  JSON.stringify({
    schema: "codex-security.classify-severity.v1",
    at: "2023-11-14T22:13:20.000Z",
    code,
    ordinal,
  });

test.each([false, true])(
  "uses only existing review and terminal writes (diagnostics enabled: %s)",
  async (enabled) => {
    using host = protocolHost(({ id }, send) =>
      send({
        jsonrpc: "2.0",
        id,
        error: { code: -32000, message: "Review failed" },
      }),
    );
    const diagnostics = enabled
      ? createSeverityDiagnostics(() => timestamp)
      : undefined;
    const frames = host.messages;
    const run = runHostRecordsProtocol(
      "classify-severity",
      host.stream,
      { write: (line) => host.output.write(line) },
      { diagnostics, classificationRuns: 1 },
    );
    const findingJson = JSON.stringify({
      findingId: "one",
      title: "Example report",
      summary: "Example summary",
    });
    host.send({
      jsonrpc: "2.0",
      id: "run-one",
      method: "run",
      params: {
        version: 1,
        model: "synthetic-model",
        effort: "high",
        records: [
          {
            id: "one",
            revision: 1,
            findingJson,
            inputSha256: createHash("sha256").update(findingJson).digest("hex"),
          },
        ],
      },
    });
    expect(await run).toBe(1);
    expect(frames.map((frame) => frame.method)).toEqual([
      "review.run",
      undefined,
    ]);
    expect(frames[1]).toMatchObject({
      id: "run-one",
      result: {
        status: "unresolved",
        error: {
          code: "review_failed",
          recordId: "one",
          message: "Review failed",
        },
      },
    });
    expect(frames.map((frame) => frame.cliDiagnostics)).toEqual(
      enabled
        ? [
            {
              records: [
                original("invocation_started"),
                original("input_validated"),
                original("review_requested", 1),
              ],
              dropped: 0,
            },
            {
              records: [
                original("review_failed", 1),
                original("exit_unresolved"),
              ],
              dropped: 0,
            },
          ]
        : [undefined, undefined],
    );
  },
);

test("records cancellation without including the host error message", () => {
  const diagnostics = createSeverityDiagnostics(() => timestamp);
  expect(
    diagnostics.take({ error: { code: -32800, message: "private-sentinel" } }),
  ).toEqual({
    records: [original("invocation_started"), original("exit_cancelled")],
    dropped: 0,
  });
});

test("diagnostic clock failures only affect the reported drop count", () => {
  const diagnostics = createSeverityDiagnostics(() => Number.NaN);
  expect(
    diagnostics.take({ error: { code: -32602, message: "private-sentinel" } }),
  ).toEqual({ records: [], dropped: 2 });
});

test.each([
  ["long", ["--conditions=codex-security-records-logs-v1"], "", true],
  ["separate", ["--conditions", "codex-security-records-logs-v1"], "", true],
  ["short", ["-C", "codex-security-records-logs-v1"], "", true],
  ["environment", [], "--conditions=codex-security-records-logs-v1", true],
  ["unrelated", ["--conditions=another-feature"], "", false],
] as const)(
  "resolves the %s Node condition",
  async (_name, flags, options, enabled) => {
    const source = new URL(
      "../src/classify-severity-diagnostics.ts",
      import.meta.url,
    ).href;
    const js = `import { severityDiagnosticsEnabled } from ${JSON.stringify(source)}; console.log(severityDiagnosticsEnabled());`;
    const { status, stdout } = await runCommand(
      "node",
      [
        "--no-warnings",
        "--experimental-strip-types",
        ...flags,
        "--input-type=module",
        "-e",
        js,
      ],
      {
        env: { ...process.env, NODE_OPTIONS: options },
      },
    );
    expect(status).toBe(0);
    expect(stdout.trim()).toBe(String(enabled));
  },
);
