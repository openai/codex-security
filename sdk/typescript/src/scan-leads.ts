import { hash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { dependencySourceRoots } from "./dependency-sources.js";
import type { DependencyResolution } from "./dependency-tools.js";
import { ConfigurationError, errorMessage } from "./errors.js";
import { indexLeadReports, type LeadReport } from "./lead-reports.js";
import {
  type DocumentRootSource,
  readRegularInputFileBytes,
} from "./prompt-files.js";
import { resolveInputPath } from "./runtime.js";
import { sarifLeadContext } from "./sarif-leads.js";
import {
  DEFAULT_LEAD_WORKERS,
  DEFAULT_ON_LEAD_RESOLUTION_FAILURE,
  DEFAULT_SCAN_MODE,
  ScanSettingsSchema,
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

export type ScanLeads = NonNullable<
  Awaited<ReturnType<typeof prepareScanLeads>>
>;

export function resolveLeadSources(sources: string[], directory: string) {
  return sources.map((source) =>
    source === "dependencies" ? source : resolveInputPath(source, directory),
  );
}

export async function readScanLeadInputs(
  leadSources: string[],
  repository: string | DocumentRootSource,
  supplied?: Map<string, LeadReport & { content: Buffer }>,
) {
  const sources = new Set(resolveLeadSources(leadSources, process.cwd()));
  const inputs: LeadSourcePreview[] = [];
  for (const source of sources) {
    if (source === "dependencies") {
      inputs.push({ source });
    } else {
      const bytes = await readRegularInputFileBytes(source, repository);
      const sha256 = hash("sha256", bytes);
      const { alerts, content, runs } = activeReport(bytes);
      inputs.push({ source, sha256, alerts });
      if (alerts) supplied?.set(sha256, { content, runs, sha256 });
    }
  }

  return { sources, inputs, digest: inputDigest(inputs) };
}

export async function prepareScanLeads(
  {
    mode = DEFAULT_SCAN_MODE,
    leadSources,
    dependencySources: directories = [],
    leadWorkers,
    onLeadResolutionFailure,
  }: ScanSettings,
  repository: string,
  hosted = false,
) {
  const schema = ScanSettingsSchema.shape;
  const dependencies = leadSources?.includes("dependencies");
  if (!schema.dependencySources.safeParse(directories).success)
    throw new ConfigurationError(
      "Expected a list of dependency source directories.",
    );
  if (directories.length && !dependencies)
    throw new ConfigurationError(
      "--dependency-source requires --include-dependencies or dependencies in scan.inputs.",
    );
  if (onLeadResolutionFailure !== undefined) {
    if (!dependencies)
      throw new ConfigurationError(
        "--on-lead-resolution-failure requires --include-dependencies or dependencies in scan.inputs.",
      );
    if (
      !schema.onLeadResolutionFailure.safeParse(onLeadResolutionFailure).success
    )
      throw new ConfigurationError(
        "--on-lead-resolution-failure must be fail or warn.",
      );
  }
  if (!leadSources?.length) {
    if (leadWorkers !== undefined)
      throw new ConfigurationError(
        "A reviewer count requires a SARIF report or dependency review.",
      );
    return;
  }
  if (mode !== "standard" || hosted)
    throw new ConfigurationError("Lead review requires a local Standard scan.");
  if (!schema.leadWorkers.safeParse(leadWorkers).success)
    throw new ConfigurationError(
      "The reviewer count must be a positive integer, including the coordinator.",
    );

  const dependencySources = await dependencySourceRoots(
    directories,
    repository,
  );
  const supplied = new Map<string, LeadReport & { content: Buffer }>();
  const { sources, inputs, digest } = await readScanLeadInputs(
    leadSources,
    repository,
    supplied,
  );
  const settings = {
    leadWorkers: leadWorkers ?? DEFAULT_LEAD_WORKERS,
    ...(dependencies && {
      onLeadResolutionFailure:
        onLeadResolutionFailure ?? DEFAULT_ON_LEAD_RESOLUTION_FAILURE,
    }),
  };
  return {
    dependencySources,
    preview: {
      leadSources: inputs,
      ...(dependencySources.length && { dependencySources }),
      ...settings,
    },
    recipe: {
      leadSources: [...sources],
      ...settings,
      // Verify identity on resume without persisting a grant to read these paths.
      ...(dependencySources.length && {
        dependencySourcesSha256: hash(
          "sha256",
          JSON.stringify(dependencySources),
        ),
      }),
      ...(digest && { leadsSha256: digest }),
    },
    supplied,
  };
}

// Keep the inventory tools and EPSS out of plain scans and supplied SARIF.
async function dependencyReport(options: DependencyResolution) {
  const { dependencySarif, resolveDependencies } =
    await import("./dependency-tools.js");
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
  return {
    content: Buffer.from(JSON.stringify(dependencySarif(results))),
    runs: [
      alerts.map(({ ruleId, properties, versions }, result) => ({
        ruleId,
        result,
        package: properties.package,
        versions,
      })),
    ],
    hasScores: Boolean(scores),
    matches: alerts.map(({ ids, copies }) => ({ ids, copies })),
  };
}

export async function stageScanLeads(
  { recipe, supplied, dependencySources }: ScanLeads,
  directory: string,
  options: DependencyResolution,
) {
  const reports = [...supplied.values()];
  const dependencies = recipe.leadSources.includes("dependencies")
    ? await dependencyReport({ ...options, dependencySources })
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
  return indexLeadReports(index);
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
    // Only inspect links if an inactive result needs to be removed.
    let inactive: "omit" | "placeholder" | undefined;
    const runs: LeadReport["runs"] = [];
    for (const value of array(report["runs"], "SARIF runs")) {
      const run = record(value, "SARIF run");
      const tool = record(run["tool"], "SARIF tool");
      const driver = record(tool["driver"], "SARIF driver");
      const name = requiredText(driver["name"], "SARIF driver name");
      validateSarifRun(run, name);
      const results = optionalArray(run["results"], "SARIF results");
      const ids: LeadReport["runs"][number] = [];
      const resolveRule = resultRule(tool);
      const active = [];
      for (const [index, value] of results.entries()) {
        const result = record(value, "SARIF result");
        if (!activeResult(result)) {
          // A SARIF link in any run can point into a different run. Leave
          // inactive slots uncitable and strip their contents before staging.
          inactive ??= /sarif:\//iu.test(JSON.stringify(report))
            ? "placeholder"
            : "omit";
          if (inactive === "placeholder")
            active.push({ kind: "pass", message: { text: "Inactive" } });
          continue;
        }
        // The reviewer sees filtered indexes. Preserve the input index as well.
        const { ruleId, descriptor } = resolveRule(result);
        ids[active.length] = {
          result: index,
          ruleId,
          context: sarifLeadContext(result, run, name, descriptor),
        };
        active.push(result);
        alerts++;
      }
      runs.push(ids);
      if (inactive) run["results"] = active;
    }
    return {
      alerts,
      runs,
      content: inactive ? Buffer.from(JSON.stringify(report)) : bytes,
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
    return { label: text(entry[field]), value: select(entry) };
  });
  return (ref: Record<string, unknown>) => {
    let match: number | null | undefined;
    const index = ref["index"];
    if (index !== undefined && index !== -1) {
      if (typeof index !== "number" || !Number.isInteger(index) || index < 0)
        throw new Error("Invalid SARIF reference index.");
      match = index + (field === "name" ? 1 : 0);
    }
    if (ref["guid"] !== undefined) {
      const guid = requiredText(ref["guid"], "SARIF guid");
      const byGuid = aliases.get(alias("guid", guid));
      if (byGuid == null || (match !== undefined && match !== byGuid))
        throw new Error("Invalid or ambiguous SARIF GUID.");
      match = byGuid;
    }
    // An index or GUID disambiguates duplicate labels. A standalone rule
    // needs no descriptor, and an empty component selects the driver.
    const label =
      ref[field] === undefined
        ? null
        : requiredText(ref[field], `SARIF ${field}`);
    if (match === undefined && label) match = aliases.get(alias(field, label));
    if (match === undefined && field === "id") return;
    if (
      match === undefined &&
      (ref["index"] === -1 || !Object.keys(ref).length)
    )
      match = 0;
    const entry = match == null ? undefined : entries[match];
    if (!entry || (label && entry.label !== label))
      throw new Error("Invalid or ambiguous SARIF reference.");
    return entry.value;
  };
}

function resultRule(tool: Record<string, unknown>) {
  const components = leadReferences(
    [tool["driver"], ...optionalArray(tool["extensions"], "SARIF extensions")],
    "name",
    (component) =>
      leadReferences(
        optionalArray(component["rules"], "SARIF rules"),
        "id",
        (rule) => rule,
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
        ? {}
        : record(rule["toolComponent"], "SARIF tool component"),
    )!;
    const id =
      result["ruleId"] === undefined
        ? null
        : requiredText(result["ruleId"], "SARIF rule ID");
    const indexed = indexes.length > 0 || rule["guid"] !== undefined;
    const descriptor = component({
      index: indexes[0],
      id: rule["id"] !== undefined || indexed ? rule["id"] : result["ruleId"],
      guid: rule["guid"],
    });
    const parent = text((descriptor ?? rule)["id"]);
    if ((descriptor && parent === null) || new Set(indexes).size > 1)
      throw new Error("Invalid SARIF rule reference.");
    if (result["rule"] !== undefined && !id && !parent)
      throw new Error("Unresolved SARIF rule reference.");
    if (id && parent && id !== parent && !id.startsWith(parent + "/"))
      throw new Error("SARIF rule IDs disagree.");
    return { ruleId: id ?? parent, descriptor };
  };
}
