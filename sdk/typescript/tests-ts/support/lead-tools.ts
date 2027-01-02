import { expect } from "bun:test";
import { zipSync } from "fflate";
import { join } from "node:path";
import { parse } from "smol-toml";
import type { JsonObject } from "../../src/config.js";
import { PLUGIN_ROOT } from "../plugin-root.js";
import { readJson } from "./json.js";

export function osvArchive(
  ...records: { id: string; [key: string]: unknown }[]
) {
  const files = Object.fromEntries(
    records.map((r) => [r.id + ".json", Buffer.from(JSON.stringify(r))]),
  );
  return new Response(Buffer.from(zipSync(files)));
}

export async function exampleLeadFinding() {
  const example = await readJson<{ findings: JsonObject[] }>(
    join(PLUGIN_ROOT, "examples/completed-scan/findings.json"),
  );
  const {
    findingId,
    occurrenceId,
    fingerprints,
    provenance,
    extensions,
    ...finding
  } = example.findings[0]!;
  return Object.assign(finding, {
    codeEvidence: [
      {
        id: "write",
        label: "Archive write",
        path: "src/extract.py",
        startLine: 41,
        code: "destination = root / entry.name",
        explanation:
          "The caller uses the archive entry without checking containment.",
      },
    ],
  });
}

export function toolServer(overrides: readonly string[]) {
  const name = "dependency_investigation";
  const override = overrides.find(
    (value) => value.startsWith("mcp_servers") && value.includes(name),
  );
  if (!override) return;
  const servers = parse(override)["mcp_servers"] as Record<
    string,
    { url: string }
  >;
  const server = servers[name]!;
  expect(server).toMatchObject({
    required: true,
    default_tools_approval_mode: "approve",
  });
  return async (tool: string, args: Record<string, unknown> = {}) => {
    const response = await fetch(server.url, {
      method: "POST",
      headers: {
        accept: "application/json, text/event-stream",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: tool, arguments: args },
      }),
    });
    const { result } = (await response.json()) as {
      result: { isError?: boolean; content: { text: string }[] };
    };
    const text = result.content[0]!.text;
    if (result.isError) throw new Error(text);
    return JSON.parse(text) as unknown;
  };
}
