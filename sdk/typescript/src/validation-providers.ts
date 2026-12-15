import { z } from "zod";
import { continuumProviderFromConfig } from "./continuum-validation-provider.js";
import { ConfigurationError } from "./errors.js";
import type { HostedScannerHttpOptions } from "./hosted-scanner-http.js";
import { asRecord } from "./record.js";
import type { ValidationProviderSettings } from "./scan-settings.js";
import { TenzaiValidationProvider } from "./tenzai-validation-provider.js";
import type {
  ValidationProvider,
  ValidationProviderConfiguration,
} from "./validation-provider.js";

export function validationProviderFromConfiguration(
  configuration: ValidationProviderConfiguration | ValidationProviderSettings,
): ValidationProvider {
  return resolveValidationProvider(configuration).provider;
}

/** A destination is not permission to submit. Only the saved-scan CLI supplies a file and IDs. */
export function resolveValidationProvider(
  settings: ValidationProviderSettings | undefined,
  { config, provider }: { config?: string; provider?: string } = {},
  values: string[] = [],
  http: HostedScannerHttpOptions = {},
) {
  if (!settings)
    throw new ConfigurationError(
      "Select a project file with scan.validation using -c FILE.",
    );
  const name = (provider ?? settings.provider)?.trim().toLowerCase();
  if (!name)
    throw new ConfigurationError(
      "Choose a validation provider with validate --scan ID --provider NAME, scan --validate=continuum, or scan.validation.provider in the project file.",
    );
  if (name === "continuum")
    return {
      provider: continuumProviderFromConfig(asRecord(settings.continuum) ?? {}),
      configuration: { provider: name, continuum: settings.continuum },
    };
  if (name === "tenzai") {
    if (!config)
      throw new ConfigurationError(
        "Tenzai starts paid tests. Select a trusted file and findings explicitly with codex-security validate --scan SCAN_ID -c FILE --provider tenzai OCCURRENCE_ID.",
      );
    return {
      selectedOccurrences: tenzaiSelection(values),
      provider: new TenzaiValidationProvider(settings.tenzai, http),
      configuration: { provider: name, tenzai: settings.tenzai },
    };
  }
  throw new ConfigurationError(
    `Unknown validation provider: ${provider ?? settings.provider}`,
  );
}

function tenzaiSelection(values: string[]) {
  if (!values.length)
    throw new ConfigurationError(
      "Tenzai starts paid tests. Choose at least one open OCCURRENCE_ID from the scan.",
    );
  const selected = new Map<string, string | undefined>();
  for (const value of values) {
    const [id, testId, extra] = value.split("@");
    if (
      !id?.startsWith("occ_") ||
      selected.has(id) ||
      extra !== undefined ||
      (testId !== undefined && !z.regexes.guid.test(testId))
    )
      throw new ConfigurationError(
        "Specify each Tenzai occurrence once as OCCURRENCE_ID, or OCCURRENCE_ID@TEST_ID to authorize a paid replacement.",
      );
    selected.set(id, testId?.toLowerCase());
  }
  return selected;
}
