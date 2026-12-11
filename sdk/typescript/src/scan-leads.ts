import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import {
  dependencyInventory,
  packageKey,
  type DependencyScope,
} from "./dependency-leads.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import { osvLeadRecord } from "./exploitability/advisory.js";
import { readRegularInputFileBytes } from "./prompt-files.js";
import { asRecord } from "./record.js";
import { resolveInputPath } from "./runtime.js";
import {
  acceptedSarifSuppression,
  array,
  optionalArray,
  record,
  requiredText,
  sarifArtifactReferences,
  sarifDescriptors,
  text,
  validateSarifRun,
} from "./scanner-import.js";

export const leadCatalogSummary = z.object({
  sha256: z.string(),
  packages: z.int(),
  leads: z.int(),
  sources: z.int(),
  dependencies: z
    .object({
      manifests: z.int(),
      versions: z.int(),
      unparsed: z.int(),
      unresolved: z.int(),
    })
    .optional(),
});
export type LeadCatalogSummary = z.infer<typeof leadCatalogSummary>;

// Call sites often omit the namespace. Keep the full symbol in the lead.
function addSearchTerms(
  terms: Set<string>,
  symbols: readonly string[],
  ...descriptions: (string | null | undefined)[]
) {
  function add(symbol: string) {
    const leaf = symbol
      .replace(/\(\)$/u, "")
      .split(/::|[.#]/u)
      .at(-1);
    if (leaf && /^[a-zA-Z_$][a-zA-Z0-9_$]*$/u.test(leaf)) terms.add(leaf);
  }
  for (const name of symbols) add(name);
  for (const description of descriptions) {
    if (!description) continue;
    for (const match of description.matchAll(
      /`([a-zA-Z_$][a-zA-Z0-9_$.:#]*(?:\(\))?)`/gu,
    )) {
      const name = match[1]!;
      if (/[a-z][A-Z]|[._#]|::|\(\)/u.test(name)) add(name);
    }
  }
}

type Store = (content: string) => string;
interface LeadGroup {
  package?: string;
  via?: { manifest: string; importer: string };
  run?: number;
  leads: Set<string>;
  terms: Set<string>;
  artifacts?: string[];
  threadFlowLocations?: string;
  sources?: number;
}

// Preserve SARIF indexes and URI labels without ever opening a reported path.
function referencedArtifacts(
  run: Record<string, unknown>,
  results: unknown[],
  artifacts: unknown[],
) {
  const cached = optionalArray(
    run["threadFlowLocations"],
    "SARIF thread flow locations",
  );
  if (!artifacts.length && !cached.length) return;
  const { locations, flowIndexes } = sarifArtifactReferences(results);
  let threadFlowLocations: string | undefined;
  if (flowIndexes.size) {
    const selected = new Map<number, unknown>();
    for (const index of flowIndexes) {
      const flow = record(cached[index], "SARIF thread flow location");
      selected.set(index, flow);
      for (const ref of sarifArtifactReferences(flow).locations)
        locations.push(ref);
    }
    threadFlowLocations = JSON.stringify(Object.fromEntries(selected));
  }
  const indexes = new Set<number>();
  const uris = new Set<string>();
  const key = (location: Record<string, unknown>) =>
    JSON.stringify([location["uriBaseId"], location["uri"]]);
  for (const location of locations) {
    if (typeof location["index"] === "number" && location["index"] >= 0)
      indexes.add(location["index"]);
    else if (text(location["uri"])) uris.add(key(location));
  }
  const files = [];
  for (const [index, value] of artifacts.entries()) {
    const artifact = record(value, "SARIF artifact");
    const location = asRecord(artifact["location"]);
    if (!indexes.has(index) && !(location && uris.has(key(location)))) continue;
    const content = asRecord(artifact["contents"])?.["text"];
    files.push({ index, location, content });
  }
  return { files, threadFlowLocations };
}

function activeResult(result: Record<string, unknown>) {
  const kind = result["kind"] ?? "fail";
  return (
    (kind === "fail" || kind === "review") &&
    result["baselineState"] !== "absent" &&
    !optionalArray(result["suppressions"], "SARIF suppressions").some(
      acceptedSarifSuppression,
    )
  );
}

function messageText(value: unknown) {
  const message = asRecord(value);
  return text(message?.["text"]) ?? text(message?.["markdown"]);
}

// Resolve references and check every run before any optional public lookup.
export function parseLeadSarif(bytes: Buffer) {
  try {
    const input = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const report = record(JSON.parse(input), "SARIF report");
    if (report["version"] !== "2.1.0")
      throw new Error("Expected version 2.1.0.");
    return {
      report,
      runs: array(report["runs"], "SARIF runs").map(parseLeadRun),
    };
  } catch (cause) {
    throw new ConfigurationError(
      `Invalid SARIF 2.1.0 leads file: ${errorMessage(cause)}`,
      { cause },
    );
  }
}

function parseLeadRun(value: unknown, runIndex: number) {
  const run = record(value, "SARIF run");
  const tool = record(run["tool"], "SARIF tool");
  const driver = record(tool["driver"], "SARIF driver");
  const origin = requiredText(driver["name"], "SARIF driver name");
  validateSarifRun(run, origin);

  const resolveRule = sarifDescriptors(tool, "rules");
  const active = [];
  for (const [index, entry] of optionalArray(
    run["results"],
    "SARIF results",
  ).entries()) {
    const result = record(entry, "SARIF result");
    if (!activeResult(result)) continue;
    const ref = asRecord(result["rule"]);
    const id = text(result["ruleId"]) ?? text(ref?.["id"]);
    const { descriptor: rule, owner } = resolveRule({
      ...ref,
      id,
      index: result["ruleIndex"] ?? ref?.["index"],
    });
    if (rule && id && id !== rule["id"])
      throw new Error("SARIF ruleIndex and ruleId disagree.");
    const ruleId = id ?? text(rule?.["id"]);
    const message = record(result["message"], "SARIF message");
    const summary = messageText(message);
    let template: string | undefined;
    if (!summary) {
      const key = requiredText(message["id"], "SARIF message id");
      const value =
        asRecord(rule?.["messageStrings"])?.[key] ??
        asRecord(owner?.["globalMessageStrings"])?.[key];
      template = requiredText(messageText(value), "SARIF message template");
    }
    const related = optionalArray(
      result["relatedLocations"],
      "SARIF related locations",
    );
    const first = optionalArray(result["locations"], "SARIF locations")[0];
    const physical = asRecord(asRecord(first)?.["physicalLocation"]);
    active.push({
      index,
      result,
      ruleId,
      rule,
      summary,
      template,
      related,
      physical,
    });
  }
  const artifacts = optionalArray(run["artifacts"], "SARIF artifacts");
  const linked = referencedArtifacts(
    run,
    active.map((a) => a.result),
    artifacts,
  );
  return { run, runIndex, origin, active, artifacts, linked };
}

function sarifGroups(bytes: Buffer, store: Store) {
  const groups: LeadGroup[] = [];
  for (const { runIndex, origin, active, linked } of parseLeadSarif(bytes)
    .runs) {
    const ruleFiles = new Map<Record<string, unknown>, string>();
    const terms = new Set<string>();
    const leads = new Set<string>();
    for (const alert of active) {
      const {
        result,
        index,
        rule,
        ruleId,
        summary,
        template,
        related,
        physical,
      } = alert;
      if (rule && !ruleFiles.has(rule)) {
        ruleFiles.set(rule, store(JSON.stringify(rule)));
        addSearchTerms(
          terms,
          [],
          messageText(rule["shortDescription"]),
          messageText(rule["fullDescription"]),
          messageText(rule["help"]),
        );
      }
      addSearchTerms(terms, [], summary);
      for (const location of related)
        addSearchTerms(terms, [], messageText(asRecord(location)?.["message"]));
      leads.add(
        JSON.stringify({
          id: `${ruleId ?? "result"}@${runIndex}:${index}`,
          origin,
          ruleId,
          level: result["level"],
          summary: summary ?? undefined,
          template: template && store(template),
          artifactLocation: physical?.["artifactLocation"],
          startLine: asRecord(physical?.["region"])?.["startLine"],
          rule: rule && ruleFiles.get(rule),
          detail: store(JSON.stringify(result)),
        }),
      );
    }
    if (!leads.size) continue;
    const group: LeadGroup = { run: runIndex, leads, terms };
    if (linked) {
      let sources = 0;
      group.artifacts = linked.files.map(({ index, location, content }) => {
        const blob = typeof content === "string" ? store(content) : undefined;
        if (blob) sources++;
        return JSON.stringify({ index, location, blob });
      });
      group.sources = sources;
      if (linked.threadFlowLocations)
        group.threadFlowLocations = store(linked.threadFlowLocations);
    }
    groups.push(group);
  }
  return groups;
}

// Validate one raw OSV record at a time. Unmatched records need no staged files.
function* advisoryLines(bytes: Buffer) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let start = 0;
  let line = 0;
  while (start < bytes.length) {
    line++;
    const newline = bytes.indexOf(10, start);
    const end = newline < 0 ? bytes.length : newline;
    const row = decoder.decode(bytes.subarray(start, end)).trim();
    start = end + 1;
    if (!row) continue;
    try {
      yield osvLeadRecord.parse(JSON.parse(row));
    } catch (cause) {
      throw new ConfigurationError(
        `Invalid OSV record on line ${line}: ${errorMessage(cause)}`,
        { cause },
      );
    }
  }
}

async function dependencyGroups(
  bytes: Buffer,
  repository: string,
  scope: DependencyScope,
  store: Store,
) {
  const inventory = await dependencyInventory(repository, scope);
  const groups = new Map<string, LeadGroup>();
  for (const record of advisoryLines(bytes)) {
    if (record.withdrawn) continue;
    const byPackage = Map.groupBy(
      (record.affected ?? []).flatMap((affected) => {
        const selected = inventory.match(record, affected);
        if (!selected) return [];
        return [{ ...affected, selected }];
      }),
      ({ entry: { package: pkg } }) => pkg && `${pkg.ecosystem}:${pkg.name}`,
    );
    for (const [name, affected] of byPackage) {
      if (!name) continue;
      const key = packageKey(name);
      let item = groups.get(key);
      if (!item) {
        item = {
          package: key,
          via: inventory.via.get(key),
          leads: new Set(),
          terms: new Set(),
        };
        groups.set(key, item);
      }
      const symbols = [...new Set(affected.flatMap((entry) => entry.symbols))];
      addSearchTerms(item.terms, symbols, record.summary, record.details);
      item.leads.add(
        JSON.stringify({
          id: record.id,
          aliases: record.aliases,
          origin: "OSV",
          summary: record.summary,
          symbols,
          // Positions correspond to the affected entries in the detail file.
          selected: affected.map((item) => item.selected),
          detail: store(
            JSON.stringify({
              affected: affected.map((item) => item.entry),
              details: record.details,
              database_specific: record["database_specific"],
            }),
          ),
        }),
      );
    }
  }
  // Prioritize direct dependencies and framework callees.
  const rank = ({ via }: LeadGroup) =>
    !via ? 3 : via.manifest.includes("/") ? 2 : 1;
  return {
    groups: [...groups.values()].sort((a, b) => rank(a) - rank(b)),
    dependencies: inventory.summary,
  };
}

export async function readScanLeads(
  input: { sarif: string } | { database: string },
  repository: string,
  scope: DependencyScope = { paths: [], excludePaths: [] },
) {
  const path =
    "sarif" in input
      ? resolveInputPath(input.sarif, process.cwd())
      : input.database;
  const bytes = await readRegularInputFileBytes(path, repository);
  // Store each distinct file or advisory body once, under a generated name.
  const blobs = new Map<string, string>();
  const store = (content: string) => {
    let blob = blobs.get(content);
    if (blob === undefined) {
      blob = `text/${blobs.size}`;
      blobs.set(content, blob);
    }
    return blob;
  };
  const summary: LeadCatalogSummary = {
    sha256: createHash("sha256").update(bytes).digest("hex"),
    packages: 0,
    leads: 0,
    sources: 0,
  };
  let groups: LeadGroup[];
  if ("sarif" in input) {
    groups = sarifGroups(bytes, store);
  } else {
    const database = await dependencyGroups(bytes, repository, scope, store);
    groups = database.groups;
    summary.dependencies = database.dependencies;
    summary.packages = groups.length;
  }
  for (const group of groups) {
    summary.leads += group.leads.size;
    summary.sources += group.sources ?? 0;
  }
  return {
    leadsFile: "sarif" in input ? path : undefined,
    summary,
    stage: (directory: string, signal: AbortSignal) =>
      stageIndex(directory, signal, groups, blobs),
  };
}

// Catalog paths are searchable labels. Only generated names reach the filesystem.
async function stageIndex(
  directory: string,
  signal: AbortSignal,
  groups: LeadGroup[],
  blobs: Map<string, string>,
) {
  signal.throwIfAborted();
  const write = (name: string, content: string) =>
    writeFile(join(directory, name), content, {
      flag: "wx",
      mode: 0o600,
      signal,
    });
  async function listing(name: string, lines: string[]) {
    if (!lines.length) return;
    await write(name, lines.join("\n") + "\n");
    return name;
  }

  if (blobs.size) await mkdir(join(directory, "text"), { mode: 0o700 });
  for (const [contents, blob] of blobs) await write(blob, contents);
  const index: string[] = [];
  for (const [i, group] of groups.entries()) {
    index.push(
      JSON.stringify({
        package: group.package,
        via: group.via,
        run: group.run,
        leads: await listing(`leads-${i}.jsonl`, [...group.leads]),
        terms: await listing(`terms-${i}.txt`, [...group.terms].sort()),
        artifacts: await listing(`artifacts-${i}.jsonl`, group.artifacts ?? []),
        threadFlowLocations: group.threadFlowLocations,
      }),
    );
  }
  await write("index.jsonl", index.join("\n"));
}
