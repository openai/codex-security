/** Download a specified asset and finding IDs from Tenable One Inventory. */
import { setTimeout as delay } from "node:timers/promises";
import { parseArgs } from "node:util";
import {
  assetFields,
  readAsset,
  readFindings,
  selectionOptions,
  cli,
} from "./capture.mts";
import { saveSelection, uuid, type Selection } from "./selection.mts";

const endpoint = "/api/v1/t1/inventory/export";
const maxBytes = 20 * 1024 * 1024;
const findingProperties = [
  "asset_id",
  "finding_id",
  "finding_name",
  "finding_severity",
  "state",
  "finding_description",
  "finding_solution",
  "file_path",
  "code_line_number",
];

type Request = (
  method: "POST" | "GET",
  path: string,
  payload?: unknown,
) => Promise<Buffer>;
type Wait = () => Promise<void>;
const pause: Wait = () => delay(2000);

export function tenableRequest(
  access: string,
  secret: string,
  send: (url: string, options: RequestInit) => Promise<Response> = fetch,
  sleep: Wait = pause,
): Request {
  if (!access || !secret)
    throw new Error(
      "Set TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY for your Tenable tenant",
    );
  if ([access, secret].some((key) => /[^\x20-\x7e]/u.test(key)))
    throw new Error("Tenable API keys must be printable ASCII header values");
  const headers = { "X-ApiKeys": `accessKey=${access};secretKey=${secret}` };
  return async (method, path, payload) => {
    if (!path.startsWith(endpoint + "/"))
      throw new Error("Invalid Tenable request path");
    const retries = method === "GET" && path.includes("/download/") ? 4 : 0;
    for (let attempt = 0; ; attempt++) {
      // Do not forward X-ApiKeys to a redirect destination.
      const response = await send("https://cloud.tenable.com" + path, {
        method,
        headers:
          payload === undefined
            ? headers
            : { ...headers, "Content-Type": "application/json" },
        body: payload === undefined ? undefined : JSON.stringify(payload),
        redirect: "manual",
        signal: AbortSignal.timeout(30000),
      });
      if (response.status === 200) {
        const chunks: Uint8Array[] = [];
        let size = 0;
        for await (const chunk of response.body ?? []) {
          size += chunk.byteLength;
          if (size > maxBytes)
            throw new Error(
              "Tenable response exceeds the requested chunk size",
            );
          chunks.push(chunk);
        }
        return Buffer.concat(chunks, size);
      }
      await response.body?.cancel().catch(() => {});
      if (response.status !== 204 || attempt >= retries)
        throw new Error(
          `Tenable returned HTTP ${response.status} for ${method} ${path}`,
        );
      await sleep();
    }
  };
}

function json(bytes: Buffer): Record<string, unknown> {
  // Fractional and exponential chunk IDs are invalid.
  const result = JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(bytes),
    (_key: string, value: unknown, context?: { source?: string }) =>
      typeof value === "number" && /[.eE]/u.test(context?.source ?? "")
        ? null
        : value,
  );
  if (result && typeof result === "object" && !Array.isArray(result))
    return result;
  throw new Error("Invalid Tenable JSON response");
}

async function* exportChunks(
  kind: "assets" | "findings",
  id: string,
  request: Request,
  sleep: Wait,
) {
  const assets = kind === "assets";
  const query = new URLSearchParams({
    properties: (assets ? assetFields : findingProperties).join(","),
    file_format: "CSV",
    use_readable_name: "false",
    max_chunk_file_size: String(maxBytes),
  });
  const job = json(
    await request("POST", `${endpoint}/${kind}?${query}`, {
      filters: [
        {
          property: assets ? "asset_id" : "finding_id",
          operator: "=",
          value: [id],
        },
      ],
    }),
  );
  const exportId = job["export_id"];
  if (!exportId || typeof exportId !== "string")
    throw new Error("Tenable did not return an export ID");
  const jobId = uuid(exportId);
  const jobPath = endpoint + "/" + jobId;
  for (let poll = 0; poll < 60; poll++) {
    const status = json(await request("GET", jobPath + "/status"));
    if (status["export_id"] !== exportId)
      throw new Error("Tenable returned a status for an unexpected export ID");
    if (status["status"] === "FINISHED") {
      const chunks = status["chunks_available"];
      if (
        !Array.isArray(chunks) ||
        chunks.some((i) => !Number.isSafeInteger(i) || i < 0)
      )
        throw new Error("Tenable returned invalid chunk numbers");
      if (new Set(chunks).size !== chunks.length)
        throw new Error("Tenable returned duplicate chunk numbers");
      for (const chunk of chunks) {
        const path = jobPath + "/download/" + chunk;
        yield [path, await request("GET", path)] as const;
      }
      return;
    }
    if (status["status"] !== "QUEUED" && status["status"] !== "PROCESSING")
      throw new Error(
        `Tenable export ${jobId} ended with status ${status["status"]}`,
      );
    await sleep();
  }
  throw new Error(`Tenable export ${jobId} did not finish within 60 polls`);
}

export async function download(
  assetId: string,
  findingIds: string[],
  url: string,
  output: string,
  request: Request,
  sleep: Wait = pause,
) {
  assetId = uuid(assetId);
  const ids = findingIds.map(uuid);
  if (!ids.length || ids.length !== new Set(ids).size)
    throw new Error("Select one or more distinct Tenable finding UUIDs");
  return saveSelection(output, url, async () => {
    const asset = await readAsset(
      exportChunks("assets", assetId, request, sleep),
      assetId,
      true,
    );
    const findings: Selection["findings"] = [];
    for (const id of ids) {
      const rows = await readFindings(
        exportChunks("findings", id, request, sleep),
        assetId,
        "file_path",
        "code_line_number",
      );
      if (
        rows.length !== 1 ||
        String(rows[0]!["finding_id"]).toLowerCase() !== id
      )
        throw new Error(
          "Tenable did not return exactly the selected finding " + id,
        );
      findings.push(rows[0]!);
    }
    return { asset, findings };
  });
}

if (import.meta.main ?? import.meta.filename === process.argv[1])
  await cli("--finding-id UUID [--finding-id UUID ...]", async (usage) => {
    const { values } = parseArgs({
      options: {
        ...selectionOptions,
        "finding-id": { type: "string", multiple: true },
      },
    });
    if (values.help)
      return console.log(
        usage +
          "\nSet TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY for the Inventory Export API on cloud.tenable.com.\nRepeat --finding-id to select more findings.",
      );
    const {
      "asset-id": assetId,
      "finding-id": ids,
      "repository-url": url,
      output,
    } = values;
    if (!assetId || !ids || !url || !output) throw new Error(usage);
    const request = tenableRequest(
      process.env["TENABLE_ACCESS_KEY"] ?? "",
      process.env["TENABLE_SECRET_KEY"] ?? "",
    );
    const count = await download(assetId, ids, url, output, request);
    console.log(`Wrote ${count} finding(s) to ${output}.`);
  });
