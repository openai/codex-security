import { publicModelLabel, type ScanPricingContext } from "./cost-model.js";
import { isRecord } from "./record.js";
import {
  cyberProgramLabel,
  effortLabel,
  providerFamily,
} from "./runtime-labels.js";

const labels = {
  models: publicModelLabel,
  providers: providerFamily,
  efforts: (value: string) => effortLabel(value) ?? "unknown",
  cyberAccessPrograms: cyberProgramLabel,
};
type Selection = Record<keyof typeof labels, string[]>;
export type ObservedRuntime = Partial<Record<"parent" | "workers", Selection>>;

export function pricingWarning(warnings: unknown) {
  if (!Array.isArray(warnings)) return undefined;
  if (warnings.includes("pricing_model_mismatch"))
    return "pricing_model_mismatch";
  if (warnings.includes("pricing_route_unknown"))
    return "pricing_route_unknown";
  return undefined;
}

function label(key: keyof Selection, value: unknown) {
  return typeof value !== "string" || !value || value === "unknown"
    ? "unknown"
    : labels[key](value);
}

/** Union client-selected settings. Never copy arbitrary runtime strings into receipts. */
export function observedRuntime(
  ...inputs: unknown[]
): ObservedRuntime | undefined {
  const result: ObservedRuntime = {};
  let known = false;
  for (const input of inputs) {
    if (!isRecord(input)) continue;
    for (const role of ["parent", "workers"] as const) {
      const source = input[role];
      if (!isRecord(source)) continue;
      const target = (result[role] ??= {
        models: [],
        providers: [],
        efforts: [],
        cyberAccessPrograms: [],
      });
      for (const key of Object.keys(labels) as (keyof Selection)[]) {
        const values = source[key];
        for (const item of Array.isArray(values) && values.length
          ? values
          : [undefined]) {
          const value = label(key, item);
          if (value !== "unknown") known = true;
          if (!target[key].includes(value)) target[key].push(value);
        }
        target[key].sort();
      }
    }
  }
  return known ? result : undefined;
}

export function unpricedReason(
  options: {
    model: string;
    pricingContext?: ScanPricingContext;
    provider?: string;
  },
  runtime?: ObservedRuntime,
): ReturnType<typeof pricingWarning> {
  const selected = publicModelLabel(options.model);
  const route = options.pricingContext;
  const providers = new Set<string>();
  if (options.provider !== undefined)
    providers.add(providerFamily(options.provider));
  for (const role of Object.values(runtime ?? {})) {
    if (role.models.some((value) => value !== "unknown" && value !== selected))
      return "pricing_model_mismatch";
    for (const provider of role.providers)
      if (provider !== "unknown") providers.add(provider);
  }
  if (
    providers.size > 1 ||
    route?.provider === "unknown" ||
    (route?.provider === "gcp" && route.managedEndpoint === false)
  )
    return "pricing_route_unknown";
  return undefined;
}

/** Only attach a turn's context when a positive response receipt names that turn. */
export class SessionRuntime {
  provider = "unknown";
  readonly contexts = new Map<
    string,
    { model: string; effort: string; access: string }
  >();
  selection?: Selection;

  context(payload: Record<string, unknown>) {
    const turnId = payload["turn_id"];
    if (typeof turnId !== "string" || !turnId) return;
    this.contexts.set(turnId, {
      model: label("models", payload["model"]),
      effort: label("efforts", payload["effort"]),
      access: label("cyberAccessPrograms", payload["cyber_access_program"]),
    });
  }

  observe(payload: Record<string, unknown>) {
    const turnId = payload["turn_id"];
    const context =
      typeof turnId === "string" ? this.contexts.get(turnId) : undefined;
    const current = (this.selection ??= {
      models: [],
      efforts: [],
      providers: [],
      cyberAccessPrograms: [],
    });
    const values = {
      models: label("models", payload["model"] ?? context?.model),
      providers: this.provider,
      efforts: context?.effort ?? "unknown",
      cyberAccessPrograms: context?.access ?? "unknown",
    };
    for (const key of Object.keys(labels) as (keyof Selection)[]) {
      if (!current[key].includes(values[key])) current[key].push(values[key]);
    }
  }
}
