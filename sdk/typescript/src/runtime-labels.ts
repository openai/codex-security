import { publicModelNames } from "./cost-model.js";
import { CYBER_ACCESS_PROGRAMS } from "./scan-settings.js";

// Reporting vocabulary only. Codex and the provider validate the original
// model and effort strings. generate-plugin-defaults.mjs shares these labels
// with the workbench's native rollout reader.
export const runtimeLabels = Object.freeze({
  models: publicModelNames,
  efforts: Object.freeze([
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
    "ultra",
  ]),
  providers: Object.freeze([
    "openai",
    "amazon-bedrock",
    "gcp",
    "openrouter",
    "fireworks",
    "ollama",
    "lmstudio",
  ]),
  cyberAccessPrograms: Object.freeze(CYBER_ACCESS_PROGRAMS),
});

export function member<T extends string>(values: readonly T[], value: unknown) {
  return values.find((item) => item === value);
}

export const serviceTiers = [
  "auto",
  "default",
  "standard",
  "fast",
  "priority",
  "flex",
  "custom",
] as const;

export function effortLabel(effort: unknown): string | undefined {
  if (effort === undefined) return undefined;
  return member(runtimeLabels.efforts, effort) ?? "custom";
}

export function providerFamily(provider: unknown): string {
  if (provider === undefined) return "openai";
  if (provider === "amazon-bedrock-runtime") return "amazon-bedrock";
  return member(runtimeLabels.providers, provider) ?? "custom";
}

export function cyberProgramLabel(program: string): string {
  return member(runtimeLabels.cyberAccessPrograms, program) ?? "custom";
}
