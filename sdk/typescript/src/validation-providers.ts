import { asRecord } from "./record.js";
import { continuumProviderFromConfig } from "./continuum-validation-provider.js";
import { tenzaiProviderFromConfig } from "./tenzai-validation-provider.js";
import type {
  ValidationProvider,
  ValidationProviderConfiguration,
} from "./validation-provider.js";

/** Resolve built-ins without leaking provider-specific options into callers. */
export function validationProviderFromConfiguration(
  configuration: ValidationProviderConfiguration,
  tenzaiToken?: string,
): ValidationProvider {
  const name = configuration.provider.trim().toLowerCase();
  const settings = asRecord(configuration[name]) ?? {};
  if (name === "continuum") return continuumProviderFromConfig(settings);
  if (name === "tenzai") return tenzaiProviderFromConfig(settings, tenzaiToken);
  throw new Error(`Unknown validation provider: ${configuration.provider}`);
}
