/** Capture one Code Repository and its findings from Tenable One CSV files. */
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { parseArgs } from "node:util";
import { saveSelection, uuid, type Selection } from "./selection.mts";

export const assetFields = ["asset_id", "asset_class", "asset_name"];
const findingFields = [
  "asset_id",
  "finding_id",
  "finding_name",
  "severity",
  "state",
];
const optionalFields = ["description", "solution"];
const vendorNames: Record<string, string> = {
  severity: "finding_severity",
  description: "finding_description",
  solution: "finding_solution",
};
export const findingProperties = [...findingFields, ...optionalFields].map(
  (name) => vendorNames[name] ?? name,
);
// CSV exports can also use the default title header.
const aliases = { finding_name: "finding_detection_name", ...vendorNames };
type Chunks = AsyncIterable<readonly [string, Uint8Array]>;

// A quote only opens at the start of a field.
// Keep embedded newlines intact, including CRLF, and track physical line numbers.
function* records(bytes: Uint8Array) {
  const csv = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const separator = /[,\r\n]/gu;
  let pos = 0,
    line = 1;
  while (pos < csv.length) {
    const fields: string[] = [];
    if (csv[pos] !== "\r" && csv[pos] !== "\n") {
      for (;;) {
        let value = "";
        if (csv[pos] === '"') {
          const start = ++pos;
          for (;;) {
            const end = csv.indexOf('"', pos);
            if (end === -1) throw new Error("unexpected end of data");
            pos = end + 1;
            if (csv[pos] !== '"') break;
            pos++;
          }
          if (pos < csv.length && !",\r\n".includes(csv[pos]!))
            throw new Error("',' expected after '\"'");
          value = csv.slice(start, pos - 1).replaceAll('""', '"');
          for (const _ of value.matchAll(/\r\n|[\r\n]/gu)) line++;
        } else {
          separator.lastIndex = pos;
          const end = separator.exec(csv)?.index ?? csv.length;
          value = csv.slice(pos, end);
          pos = end;
        }
        if (value.length > 100 * 1024 * 1024)
          throw new Error("CSV field exceeds the size limit");
        fields.push(value);
        if (csv[pos] !== ",") break;
        pos++;
      }
    }
    yield { fields, line };
    if (csv[pos] === "\r") pos++;
    if (csv[pos] === "\n") pos++;
    line++;
  }
}

async function* rows(
  chunks: Chunks,
  kind: "asset" | "finding",
  sourceColumns: string[] = [],
) {
  const required = kind === "asset" ? assetFields : findingFields;
  let first: string | undefined;
  for await (const [path, bytes] of chunks) {
    const reader = records(bytes);
    const columns = reader.next().value?.fields ?? [];
    const index = new Map(columns.map((name, i) => [name, i]));
    const duplicate = index.size !== columns.length || index.has("");
    const missing = new Set(
      sourceColumns.filter((column) => !index.has(column)),
    );
    if (kind === "finding") {
      for (const [name, source] of Object.entries(aliases))
        if (index.has(source) && !index.has(name))
          index.set(name, index.get(source)!);
    }
    for (const name of required) if (!index.has(name)) missing.add(name);
    if (missing.size)
      throw new Error(
        `${path}: missing CSV columns: ${[...missing].sort().join(", ")}`,
      );
    if (duplicate)
      throw new Error(path + ": duplicate or empty CSV column name");
    const header = JSON.stringify(columns);
    if (first !== undefined && header !== first)
      throw new Error(path + ": column names or order differ between chunks");
    first = header;
    for (const { fields, line } of reader) {
      if (!fields.length) continue;
      const context = `${path}, line ${line}`;
      if (fields.length !== columns.length)
        throw new Error(context + ": row width does not match its CSV header");
      const get = (name: string) => fields[index.get(name)!] ?? "";
      function selected() {
        return Object.fromEntries(
          required.map((name) => {
            const value = get(name);
            if (!value.trim()) throw new Error(context + ": missing " + name);
            return [name, value];
          }),
        );
      }
      yield { get, selected, context };
    }
  }
}

export async function readAsset(chunks: Chunks, id: string, exact = false) {
  let asset: Selection["asset"] | undefined;
  for await (const { get, selected, context } of rows(chunks, "asset")) {
    if (get("asset_id").toLowerCase() !== id) {
      if (exact)
        throw new Error(context + ": API returned an unrequested asset");
      continue;
    }
    if (asset)
      throw new Error(
        context + ": multiple inventory rows match the selected asset ID",
      );
    asset = structuredClone(selected());
    if (asset["asset_class"] !== "CODE_REPOSITORY")
      throw new Error(
        context + ": selected asset must have asset_class CODE_REPOSITORY",
      );
  }
  if (!asset)
    throw new Error(
      "Selected asset ID was not found in the available asset chunks",
    );
  return asset;
}

export async function readFindings(
  chunks: Chunks,
  id: string,
  path = "",
  line = "",
) {
  const findings = new Map<string, Selection["findings"][number]>();
  for await (const { get, selected, context } of rows(
    chunks,
    "finding",
    [path, line].filter(Boolean),
  )) {
    if (get("asset_id").toLowerCase() !== id)
      throw new Error(
        context + ": finding belongs to a different or missing asset_id",
      );
    const finding: Selection["findings"][number] = selected();
    const key = get("finding_id");
    if (findings.has(key))
      throw new Error(
        context + ": duplicate finding_id in the selected export",
      );
    for (const field of optionalFields)
      if (get(field)) finding[field] = get(field);
    const file = path && get(path);
    if (file.trim()) finding["code_file_path"] = file;
    const digits = line && get(line).trim();
    if (digits) {
      if (!/^\d+$/u.test(digits))
        throw new Error(
          context + ": " + line + " must be a nonnegative integer",
        );
      const number = Number(digits);
      if (!Number.isSafeInteger(number))
        throw new Error(
          context + ": " + line + " exceeds the maximum exact line number",
        );
      if (number > 0) {
        if (!finding["code_file_path"])
          throw new Error(
            context + ": a code line number requires a mapped repository path",
          );
        finding["code_line_number"] = number;
      }
    }
    // Sliced strings can keep the entire decoded CSV chunk alive, including
    // unused columns. Detach both the selected record and its map key.
    const copy = structuredClone(finding);
    findings.set(String(copy["finding_id"]), copy);
  }
  return [...findings.values()];
}

async function* files(paths: string[]) {
  for (const path of paths) yield [path, await readFile(path)] as const;
}

export const selectionOptions = {
  "asset-id": { type: "string" },
  "repository-url": { type: "string" },
  output: { type: "string" },
  help: { type: "boolean", short: "h" },
} as const;

export async function cli(
  options: string,
  run: (usage: string) => Promise<void>,
) {
  const name = basename(process.argv[1]!);
  try {
    await run(
      `Usage: node ${name} --asset-id UUID --repository-url HTTPS_URL --output FILE ${options}\nUse the HTTPS clone URL verified for this asset. The selection JSON file must not already exist.`,
    );
  } catch (error) {
    // Node fetch reports connection failures in the cause.
    const message = error instanceof Error ? error.message : String(error);
    const cause =
      error instanceof Error && error.cause instanceof Error
        ? ": " + error.cause.message
        : "";
    console.error(name + ": " + message + cause);
    process.exitCode = 1;
  }
}

if (import.meta.main ?? import.meta.filename === process.argv[1])
  await cli(
    "--assets FILE --findings FILE... [--path-column NAME] [--line-column NAME]",
    async (usage) => {
      const { values, tokens } = parseArgs({
        options: {
          ...selectionOptions,
          assets: { type: "string" },
          findings: { type: "string" },
          "path-column": { type: "string" },
          "line-column": { type: "string" },
        },
        allowPositionals: true,
        tokens: true,
      });
      if (values.help)
        return console.log(
          usage +
            "\nRead an asset inventory and one or more findings CSV chunks.\nMap repository-relative paths with --path-column and one-based lines with --line-column. Positive lines require a path. Use 0 for an unspecified line.",
        );
      const { "asset-id": id, "repository-url": url, output, assets } = values;
      if (!id || !url || !output || !assets || !values.findings)
        throw new Error(usage);
      const paths: string[] = [];
      let collecting = false;
      for (const token of tokens) {
        if (token.kind === "option") {
          collecting = token.name === "findings";
          if (collecting) paths.push(token.value!);
        } else if (token.kind === "positional" && collecting)
          paths.push(token.value);
        else throw new Error(usage);
      }
      const assetId = uuid(id);
      const count = await saveSelection(output, url, async () => ({
        asset: await readAsset(files([assets]), assetId),
        findings: await readFindings(
          files(paths),
          assetId,
          values["path-column"],
          values["line-column"],
        ),
      }));
      console.log(`Wrote ${count} finding(s) to ${output}.`);
    },
  );
