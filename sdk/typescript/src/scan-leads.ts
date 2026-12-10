import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { ConfigurationError, errorMessage } from "./errors.js";
import { osvLeadRecord } from "./exploitability/advisory.js";
import { pythonName } from "./exploitability/package.js";
import { readRegularInputFileBytes } from "./prompt-files.js";
import { resolveInputPath } from "./runtime.js";

const text = z.string().trim().min(1);
const relativePath = z
  .string()
  .refine(
    (path) =>
      !/[\\\0]/u.test(path) &&
      !/^[a-z]:/iu.test(path) &&
      path.split("/").every((part) => part && part !== "." && part !== ".."),
    "Use a relative path with forward slashes.",
  );

// Catalog strings are data. No field is a host path, command or URL to fetch.
const leadSchema = z.strictObject({
  id: text,
  origin: text,
  summary: text,
  paths: z.array(relativePath).optional(),
  symbols: z.array(text).optional(),
  package: text.optional(),
  affected: text.optional(),
});

const sourceSchema = z.strictObject({
  package: text,
  version: text,
  path: relativePath,
  content: z.string(),
});

export const catalogSchema = z.strictObject({
  version: z.literal(1),
  leads: z.array(leadSchema).optional(),
  osv: z.array(osvLeadRecord).optional(),
  sources: z.array(sourceSchema).optional(),
});
export type LeadCatalog = z.input<typeof catalogSchema>;

export const leadCatalogSummary = z.object({
  sha256: z.string(),
  packages: z.int(),
  leads: z.int(),
  sources: z.int(),
});
export type LeadCatalogSummary = z.infer<typeof leadCatalogSummary>;

// Call sites often omit the namespace. Keep the full symbol in the lead.
function addSearchTerms(
  terms: Set<string>,
  symbols: readonly string[],
  ...descriptions: (string | undefined)[]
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

type SourceFiles = Map<string, Map<string, string>>;
interface PackageIndex {
  leads: Set<string>;
  terms: Set<string>;
  sources: SourceFiles;
}

// A missing path in a partial source tree doesn't imply a deleted file.
function changedFiles(sources: SourceFiles) {
  if (sources.size < 2) return [];
  const byPath = new Map<string, Map<string, string[]>>();
  for (const [version, files] of sources) {
    for (const [path, blob] of files) {
      let copies = byPath.get(path);
      if (!copies) byPath.set(path, (copies = new Map()));
      let versions = copies.get(blob);
      if (!versions) copies.set(blob, (versions = []));
      versions.push(version);
    }
  }
  return Array.from(byPath)
    .filter(([, copies]) => copies.size > 1)
    .map(([path, copies]) =>
      JSON.stringify({
        path,
        copies: Array.from(copies, ([blob, versions]) => ({ blob, versions })),
      }),
    );
}

export async function readScanLeads(file: string, repository: string) {
  const path = resolveInputPath(file, process.cwd());
  const bytes = await readRegularInputFileBytes(path, repository);
  let catalog: z.output<typeof catalogSchema>;
  try {
    catalog = catalogSchema.parse(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)),
    );
  } catch (cause) {
    throw new ConfigurationError(
      `Invalid lead catalog: ${errorMessage(cause)}`,
      { cause },
    );
  }

  const sha256 = createHash("sha256").update(bytes).digest("hex");
  return { ...indexScanLeads(catalog, sha256), path };
}

export function indexScanLeads(
  catalog: z.output<typeof catalogSchema>,
  sha256: string,
  path?: string,
) {
  const groups = new Map<string | null, PackageIndex>();
  const group = (name: string | null) => {
    if (name?.startsWith("PyPI:")) name = "PyPI:" + pythonName(name.slice(5));
    let value = groups.get(name);
    if (value === undefined) {
      value = { leads: new Set(), terms: new Set(), sources: new Map() };
      groups.set(name, value);
    }
    return value;
  };
  for (const lead of catalog.leads ?? []) {
    const item = group(lead.package ?? null);
    item.leads.add(JSON.stringify(lead));
    addSearchTerms(item.terms, lead.symbols ?? [], lead.summary);
  }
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
  for (const record of catalog.osv ?? []) {
    if (record.withdrawn) continue;
    const byPackage = Map.groupBy(
      record.affected ?? [],
      ({ entry: { package: pkg } }) => pkg && `${pkg.ecosystem}:${pkg.name}`,
    );
    for (const [name, affected] of byPackage) {
      if (!name) continue;
      const item = group(name);
      const symbols = [...new Set(affected.flatMap((entry) => entry.symbols))];
      addSearchTerms(item.terms, symbols, record.summary, record.details);
      item.leads.add(
        JSON.stringify({
          id: record.id,
          aliases: record.aliases,
          origin: "OSV",
          summary: record.summary,
          symbols,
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
  for (const source of catalog.sources ?? []) {
    const { package: name, version, path, content } = source;
    const blob = store(content);
    const sources = group(name).sources;
    let paths = sources.get(version);
    if (paths === undefined) sources.set(version, (paths = new Map()));
    if (paths.has(path) && paths.get(path) !== blob) {
      throw new ConfigurationError(
        `Conflicting source for ${name} ${version} ${path} in lead catalog.`,
      );
    }
    paths.set(path, blob);
  }
  const summary = { sha256, packages: 0, leads: 0, sources: 0 };
  for (const [name, { leads, sources }] of groups) {
    if (name !== null) summary.packages++;
    summary.leads += leads.size;
    for (const files of sources.values()) summary.sources += files.size;
  }
  return {
    path,
    summary,
    stage: (directory: string, signal: AbortSignal) =>
      stageIndex(directory, signal, groups, blobs),
  };
}

// Catalog paths are searchable labels. Only generated names reach the filesystem.
async function stageIndex(
  directory: string,
  signal: AbortSignal,
  groups: Map<string | null, PackageIndex>,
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
  for (const [name, { leads, terms, sources }] of groups) {
    const i = index.length;
    const versions: { version: string; manifest: string }[] = [];
    for (const [version, files] of sources) {
      const manifest = `sources-${i}-${versions.length}.jsonl`;
      await listing(
        manifest,
        Array.from(files, ([path, blob]) => JSON.stringify({ path, blob })),
      );
      versions.push({ version, manifest });
    }
    index.push(
      JSON.stringify({
        package: name,
        leads: await listing(`leads-${i}.jsonl`, [...leads]),
        terms: await listing(`terms-${i}.txt`, [...terms].sort()),
        changes: await listing(`changes-${i}.jsonl`, changedFiles(sources)),
        sources: versions,
      }),
    );
  }
  await write("index.jsonl", index.join("\n"));
}
