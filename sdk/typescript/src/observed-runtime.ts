import {
  pricingRoute,
  publicModelLabel,
  type ScanPricingContext,
} from "./cost-model.js";
import { isRecord } from "./record.js";
import { member, providerFamily, runtimeLabels } from "./runtime-labels.js";

type Selection = Record<keyof typeof runtimeLabels, string[]>;
export type ObservedRuntime = Partial<Record<"parent" | "workers", Selection>>;
const keys = Object.keys(runtimeLabels) as (keyof Selection)[];

const pricingWarnings = [
  "pricing_model_mismatch",
  "pricing_route_unknown",
] as const;
export type PricingWarning = (typeof pricingWarnings)[number];

export function isPricingWarning(code: string) {
  return member(pricingWarnings, code) !== undefined;
}

export function pricingWarning(warnings: unknown) {
  return Array.isArray(warnings)
    ? pricingWarnings.find((code) => warnings.includes(code))
    : undefined;
}

function label(key: keyof Selection, value: unknown) {
  if (typeof value !== "string" || !value || value === "unknown")
    return "unknown";
  if (key === "providers") return providerFamily(value);
  if (key === "models") return publicModelLabel(value);
  return member(runtimeLabels[key], value) ?? "custom";
}

function mergeSelection(
  source: Record<string, unknown>,
  target: Selection = {
    models: [],
    providers: [],
    efforts: [],
    cyberAccessPrograms: [],
  },
) {
  for (const key of keys) {
    const values = source[key];
    for (const item of Array.isArray(values) && values.length
      ? values
      : [undefined]) {
      const value = label(key, item);
      if (!target[key].includes(value)) target[key].push(value);
    }
  }
  return target;
}

/** Union client-selected settings. Never copy arbitrary runtime strings into receipts. */
export function observedRuntime(
  ...inputs: unknown[]
): ObservedRuntime | undefined {
  const result: ObservedRuntime = {};
  for (const input of inputs) {
    if (!isRecord(input)) continue;
    for (const role of ["parent", "workers"] as const) {
      const source = input[role];
      if (isRecord(source)) result[role] = mergeSelection(source, result[role]);
    }
  }
  let known = false;
  for (const role of Object.values(result)) {
    for (const values of Object.values(role)) {
      values.sort();
      known ||= values.some((value) => value !== "unknown");
    }
  }
  return known ? result : undefined;
}

export function unpricedReasons(
  options: {
    model: string;
    pricingContext?: ScanPricingContext;
    provider?: string;
  },
  runtime?: ObservedRuntime,
) {
  const models = new Set([publicModelLabel(options.model)]);
  const providers = new Set<string>();
  if (options.provider !== undefined)
    providers.add(providerFamily(options.provider));
  for (const role of Object.values(runtime ?? {})) {
    for (const model of role.models) if (model !== "unknown") models.add(model);
    for (const provider of role.providers)
      if (provider !== "unknown") providers.add(provider);
  }
  const reasons: PricingWarning[] = [];
  if (models.size > 1) reasons.push("pricing_model_mismatch");
  if (providers.size > 1 || pricingRoute(options.pricingContext) === "unknown")
    reasons.push("pricing_route_unknown");
  return reasons;
}

/** Only attach a turn's context when a positive response receipt names that turn. */
export class SessionRuntime {
  provider?: string;
  readonly #contexts = new Map<
    string,
    { model: string; effort: string; access: string }
  >();
  selection?: Selection;

  context(payload: Record<string, unknown>) {
    const turnId = payload["turn_id"];
    if (typeof turnId !== "string" || !turnId) return;
    this.#contexts.set(turnId, {
      model: label("models", payload["model"]),
      effort: label("efforts", payload["effort"]),
      access: label("cyberAccessPrograms", payload["cyber_access_program"]),
    });
  }

  observe(payload: Record<string, unknown>) {
    const turnId = payload["turn_id"];
    const context =
      typeof turnId === "string" ? this.#contexts.get(turnId) : undefined;
    this.selection = mergeSelection(
      {
        models: [payload["model"] ?? context?.model],
        providers: [this.provider],
        efforts: [context?.effort],
        cyberAccessPrograms: [context?.access],
      },
      this.selection,
    );
  }
}
