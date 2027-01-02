import { z } from "zod";
import {
  daybreakUnavailable,
  listEntries,
  type AppServerRequest,
} from "./cli-daybreak.js";

const catalogModel = z.object({
  id: z.string().min(1),
  model: z.string().min(1),
  hidden: z.boolean(),
  isDefault: z.boolean().optional(),
  availableAccessPrograms: z
    .object({
      cyber: z.array(z.string()).nullish(),
      daybreakAvailability: z.string().nullish(),
    })
    .nullish(),
  upgrade: z.string().nullish(),
  upgradeInfo: z.object({ model: z.string() }).nullish(),
  supportedReasoningEfforts: z.array(z.object({ reasoningEffort: z.string() })),
});

export type CatalogModel = z.infer<typeof catalogModel>;

export async function readScanModels(
  request: AppServerRequest,
  daybreak?: boolean,
) {
  const models: CatalogModel[] = [];
  // Hidden source models may still point to a visible replacement.
  for await (const row of listEntries(request, "model/list", {
    includeHidden: true,
  })) {
    const entry = catalogModel.parse(row);
    const access = entry.availableAccessPrograms;
    const programs = access?.cyber;
    // The CLI selects Blue automatically. The plugin follows the host toggle.
    // Keep incompatible rows as links, never as recommendations.
    const blue = programs?.includes("daybreakBlue");
    const useDaybreak = daybreak ?? blue;
    if (useDaybreak) {
      if (
        (!blue && !programs?.includes("daybreakRed")) ||
        daybreakUnavailable(access?.daybreakAvailability)
      )
        entry.hidden = true;
    } else if (programs?.length && !programs.includes("standard")) {
      entry.hidden = true;
    }
    models.push(entry);
  }
  return models;
}

function isCyber(model: string) {
  return /(?:^|[-_/])cyber(?:$|[-_/])/i.test(model);
}

function warnForCyber(model: string) {
  return isCyber(model) && !/(?:^|[-_/])astra(?:$|[-_/])/i.test(model);
}

/** Suggest settings only. The host owns model and effort validation. */
export function scanModelAdvice(
  { model, reasoningEffort }: { model?: string; reasoningEffort?: string },
  catalog: readonly CatalogModel[] = [],
) {
  const find = (name: string) =>
    catalog.find((entry) => entry.model === name || entry.id === name);
  const current = model ? find(model) : undefined;
  const supports = (entry: CatalogModel, effort: string) =>
    entry.supportedReasoningEfforts.some(
      (item) => item.reasoningEffort === effort,
    );

  // Only explicit links establish release order. Reject cycles even if an
  // earlier link looked usable. Never trade away the selected effort.
  function recommendations(start?: CatalogModel) {
    const seen = new Set<CatalogModel>();
    let entry = start;
    let upgrade: CatalogModel | undefined;
    let nonCyber: CatalogModel | undefined;
    while (entry) {
      if (seen.has(entry)) return {};
      seen.add(entry);
      if (
        !entry.hidden &&
        (!reasoningEffort || supports(entry, reasoningEffort))
      ) {
        if (!isCyber(entry.model)) nonCyber = entry;
        if (entry !== start && !warnForCyber(entry.model)) upgrade = entry;
      }
      const next = entry.upgradeInfo?.model ?? entry.upgrade;
      entry = next ? find(next) : undefined;
    }
    return { upgrade, nonCyber };
  }

  const { upgrade, nonCyber } = recommendations(current);
  let warning: string | undefined;
  if (model && warnForCyber(current?.model ?? model)) {
    const alternative =
      nonCyber ??
      recommendations(catalog.find((entry) => entry.isDefault)).nonCyber;
    warning = `${model} is designed for dynamic exploitation. You may get better vulnerability scanning results with ${alternative?.model ?? "the latest non-cyber model available to you"}.`;
  }
  const target = upgrade ?? current;
  const xhigh =
    reasoningEffort && /^(none|minimal|low|medium|high)$/.test(reasoningEffort)
      ? target
        ? supports(target, "xhigh")
        : "unknown"
      : false;
  return { warning, upgrade: upgrade?.model, xhigh };
}
