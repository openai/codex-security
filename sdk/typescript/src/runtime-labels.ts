import { publicModelNames } from "./cost-model.js";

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
  cyberAccessPrograms: Object.freeze([
    "standard",
    "daybreak_blue",
    "daybreak_red",
  ]),
});

export function effortLabel(effort: unknown): string | undefined {
  if (effort === undefined) return undefined;
  return typeof effort === "string" && runtimeLabels.efforts.includes(effort)
    ? effort
    : "custom";
}

export function providerFamily(provider: unknown): string {
  if (provider === undefined) return "openai";
  if (provider === "amazon-bedrock-runtime") return "amazon-bedrock";
  return typeof provider === "string" &&
    runtimeLabels.providers.includes(provider)
    ? provider
    : "custom";
}

export function cyberProgramLabel(program: string): string {
  return runtimeLabels.cyberAccessPrograms.includes(program)
    ? program
    : "custom";
}
