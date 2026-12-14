import { hash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { DependencyResolution } from "./dependency-tools.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import { readRegularInputFileBytes } from "./prompt-files.js";
import { resolveInputPath } from "./runtime.js";
import {
  DEFAULT_LEAD_WORKERS,
  DEFAULT_ON_LEAD_RESOLUTION_FAILURE,
  DEFAULT_SCAN_MODE,
  LeadSettingsSchema,
  type ScanSettings,
} from "./scan-settings.js";
import {
  acceptedSarifSuppression,
  array,
  optionalArray,
  record,
  requiredText,
  text,
  validateSarifRun,
} from "./scanner-import.js";

export const leadSourcePreview = z.object({
  source: z.string(),
  sha256: z.string().optional(),
  alerts: z.int().optional(),
});
export type LeadSourcePreview = z.infer<typeof leadSourcePreview>;

export type LeadReport = {
  runs: {
    result: number;
    ruleId: string | null;
    package?: string;
    versions?: string[];
  }[][];
} & ({ sha256: string } | { hasScores: boolean });

export type ScanLeads = NonNullable<
  Awaited<ReturnType<typeof prepareScanLeads>>
>;

export function resolveLeadSources(sources: string[], directory: string) {
  return sources.map((source) =>
    source === "dependencies" ? source : resolveInputPath(source, directory),
  );
}

export async function prepareScanLeads(
  {
    mode = DEFAULT_SCAN_MODE,
    leadSources,
    leadWorkers,
    onLeadResolutionFailure,
  }: Pick<ScanSettings, "mode"> & z.infer<typeof LeadSettingsSchema>,
  repository: string,
  hosted = false,
) {
  if (onLeadResolutionFailure !== undefined) {
    if (!leadSources?.includes("dependencies"))
      throw new ConfigurationError(
        "--on-lead-resolution-failure requires --include-dependencies or dependencies in scan.inputs.",
      );
    if (
      !LeadSettingsSchema.shape.onLeadResolutionFailure.safeParse(
        onLeadResolutionFailure,
      ).success
    )
      throw new ConfigurationError(
        "--on-lead-resolution-failure must be fail or warn.",
      );
  }
  if (!leadSources?.length) {
    if (leadWorkers !== undefined)
      throw new ConfigurationError(
        "--lead-workers requires --leads, --include-dependencies or scan.inputs.",
      );
    return;
  }
  if (mode !== "standard" || hosted)
    throw new ConfigurationError("Lead review requires a local Standard scan.");
  if (!LeadSettingsSchema.shape.leadWorkers.safeParse(leadWorkers).success)
    throw new ConfigurationError(
      "--lead-workers must be a whole percentage such as 20%, 100% or 200%.",
    );

  const sources = new Set(resolveLeadSources(leadSources, process.cwd()));
  const inputs: LeadSourcePreview[] = [];
  const supplied = new Map<string, LeadReport & { content: Buffer }>();
  for (const source of sources) {
    if (source === "dependencies") {
      inputs.push({ source });
    } else {
      const bytes = await readRegularInputFileBytes(source, repository);
      const sha256 = hash("sha256", bytes);
      const { alerts, content, runs } = activeReport(bytes);
      inputs.push({ source, sha256, alerts });
      if (alerts) supplied.set(sha256, { content, runs, sha256 });
    }
  }

  const settings = {
    leadWorkers: leadWorkers ?? DEFAULT_LEAD_WORKERS,
    ...(sources.has("dependencies") && {
      onLeadResolutionFailure:
        onLeadResolutionFailure ?? DEFAULT_ON_LEAD_RESOLUTION_FAILURE,
    }),
  };
  const digest = inputDigest(inputs);
  return {
    preview: { leadSources: inputs, ...settings },
    recipe: {
      leadSources: [...sources],
      ...settings,
      ...(digest && { leadsSha256: digest }),
    },
    supplied,
  };
}

// Keep the inventory tools and EPSS out of plain scans and supplied SARIF.
async function dependencyReport(options: DependencyResolution) {
  const { resolveDependencies } = await import("./dependency-tools.js");
  const alerts = await resolveDependencies(options);
  if (!alerts.length) return;

  const { fetchEpss } = await import("./epss.js");
  const cves = new Set(
    alerts.map(({ ruleId }) => ruleId).filter((id) => id.startsWith("CVE-")),
  );
  const scores = await fetchEpss(cves, options.signal, options.request);
  const results = alerts.map(({ ruleId, message, properties }) => ({
    ruleId,
    message,
    properties: { ...properties, epss: scores?.[ruleId] },
  }));
  const report = {
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "OSV" } }, results }],
  };
  return {
    content: Buffer.from(JSON.stringify(report)),
    runs: [
      alerts.map(({ ruleId, properties, versions }, result) => ({
        ruleId,
        result,
        package: properties.package,
        versions,
      })),
    ],
    hasScores: Boolean(scores),
  };
}

export async function stageScanLeads(
  { recipe, supplied }: ScanLeads,
  directory: string,
  options: DependencyResolution,
) {
  const reports = [...supplied.values()];
  const dependencies = recipe.leadSources.includes("dependencies")
    ? await dependencyReport(options)
    : undefined;
  if (dependencies) reports.push(dependencies);
  if (!reports.length) return;
  const index = new Map<string, LeadReport>();
  for (const [i, { content, ...report }] of reports.entries()) {
    const name = i === 0 ? "report.sarif" : `report-${i + 1}.sarif`;
    await writeFile(join(directory, name), content, {
      flag: "wx",
      mode: 0o600,
      signal: options.signal,
    });
    index.set(name, report);
  }
  return { reports: index, hasDependencies: Boolean(dependencies) };
}

function inputDigest(inputs: LeadSourcePreview[]) {
  if (inputs.length === 1) return inputs[0]!.sha256;
  const identities = inputs.map(({ source, sha256 }) => [source, sha256]);
  return hash("sha256", JSON.stringify(identities));
}

// Keep complete runs together. Rules, artifacts and flow locations are referenced by index.
function activeReport(bytes: Buffer) {
  try {
    const input = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const report = record(JSON.parse(input), "SARIF report");
    if (report["version"] !== "2.1.0")
      throw new Error("Expected version 2.1.0.");
    let alerts = 0;
    let filtered = false;
    const runs: LeadReport["runs"] = [];
    for (const value of array(report["runs"], "SARIF runs")) {
      const run = record(value, "SARIF run");
      const tool = record(run["tool"], "SARIF tool");
      const driver = record(tool["driver"], "SARIF driver");
      validateSarifRun(run, requiredText(driver["name"], "SARIF driver name"));
      const results = optionalArray(run["results"], "SARIF results");
      const ids: LeadReport["runs"][number] = [];
      const ruleId = resultRuleId(tool);
      const active = results.filter((value, index) => {
        const result = record(value, "SARIF result");
        if (!activeResult(result)) return false;
        // The reviewer sees filtered indexes. Preserve the input index as well.
        ids.push({ result: index, ruleId: ruleId(result) });
        return true;
      });
      runs.push(ids);
      alerts += active.length;
      if (active.length !== results.length) {
        run["results"] = active;
        filtered = true;
      }
    }
    return {
      alerts,
      runs,
      content: filtered ? Buffer.from(JSON.stringify(report)) : bytes,
    };
  } catch (cause) {
    throw new ConfigurationError(
      `Invalid SARIF 2.1.0 leads file: ${errorMessage(cause)}`,
      { cause },
    );
  }
}

function activeResult(result: Record<string, unknown>) {
  const kind = result["kind"] ?? "fail";
  if (kind !== "fail" && kind !== "review") return false;
  if (result["baselineState"] === "absent") return false;
  if (
    optionalArray(result["suppressions"], "SARIF suppressions").some(
      acceptedSarifSuppression,
    )
  )
    return false;
  const message = record(result["message"], "SARIF message");
  requiredText(
    message["text"] ?? message["markdown"] ?? message["id"],
    "SARIF message text or id",
  );
  return true;
}

// Unlike notification lookups, a citation must resolve every supplied
// reference to the same entry. Component indexes start after the driver.
function leadReferences<T>(
  values: unknown[],
  field: "name" | "id",
  select: (entry: Record<string, unknown>) => T,
) {
  const aliases = new Map<string, number | null>();
  function alias(key: string, value: string) {
    return key === "guid" ? "guid:" + value.toLowerCase() : key + ":" + value;
  }
  const entries = values.map((value, index) => {
    const entry = record(value, "SARIF descriptor");
    for (const key of [field, "guid"]) {
      const value = text(entry[key]);
      if (!value) continue;
      const name = alias(key, value);
      aliases.set(name, aliases.has(name) ? null : index);
    }
    return select(entry);
  });
  return (ref: Record<string, unknown>) => {
    const matches = new Set<number | null | undefined>();
    const index = ref["index"];
    if (index !== undefined && index !== -1) {
      if (typeof index !== "number" || !Number.isInteger(index) || index < 0)
        throw new Error("Invalid SARIF reference index.");
      matches.add(index + (field === "name" ? 1 : 0));
    }
    for (const key of [field, "guid"]) {
      if (ref[key] === undefined) continue;
      const name = alias(key, requiredText(ref[key], `SARIF ${key}`));
      // A rule ID may stand alone without a descriptor.
      if (key === "id" && !aliases.has(name)) continue;
      matches.add(aliases.get(name));
    }
    if (!matches.size && field === "id") return;
    if (!matches.size && index === -1) return entries[0];
    const [match] = matches;
    if (matches.size !== 1 || match == null || match >= entries.length)
      throw new Error("Invalid or ambiguous SARIF reference.");
    return entries[match];
  };
}

function resultRuleId(tool: Record<string, unknown>) {
  const components = leadReferences(
    [tool["driver"], ...optionalArray(tool["extensions"], "SARIF extensions")],
    "name",
    (component) =>
      leadReferences(
        optionalArray(component["rules"], "SARIF rules"),
        "id",
        (rule) => text(rule["id"]),
      ),
  );
  return (result: Record<string, unknown>) => {
    const rule =
      result["rule"] === undefined ? {} : record(result["rule"], "SARIF rule");
    const indexes = [result["ruleIndex"], rule["index"]].filter(
      (index) => index !== undefined && index !== -1,
    );
    const component = components(
      rule["toolComponent"] === undefined
        ? { index: -1 }
        : record(rule["toolComponent"], "SARIF tool component"),
    )!;
    const ids = [result["ruleId"], rule["id"]]
      .filter((id) => id !== undefined)
      .map((id) => requiredText(id, "SARIF rule ID"));
    const descriptor = component({
      index: indexes[0],
      id: ids[0],
      guid: rule["guid"],
    });
    if (descriptor === null || new Set(indexes).size > 1)
      throw new Error("Invalid SARIF rule reference.");
    if (descriptor) ids.push(descriptor);
    if (result["rule"] !== undefined && !ids.length)
      throw new Error("Unresolved SARIF rule reference.");
    if (new Set(ids).size > 1) throw new Error("SARIF rule IDs disagree.");
    return ids[0] ?? null;
  };
}
