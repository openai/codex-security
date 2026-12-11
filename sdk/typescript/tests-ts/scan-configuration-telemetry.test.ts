import { expect, test } from "bun:test";
import { resolveCodexProfile } from "../src/config.js";
import { configurationSources } from "../src/project-config.js";
import {
  scanConfigurationTelemetry,
  scanLaunch,
} from "../src/scan-configuration-telemetry.js";
import { DiffTarget } from "../src/targets.js";

test("scan receipts distinguish requested settings from profile selection without revealing custom names or inputs", () => {
  const overrides = {
    model: "gpt-6.2-sol",
    daybreak: true,
    profile: "private",
    profiles: {
      private: {
        daybreak: false,
        model_provider: "private",
        model: "private-model",
        model_reasoning_effort: "private-effort",
        service_tier: "private-tier",
      },
    },
    responses_api_metadata: { account: "private" },
  };
  const options = {
    [scanLaunch]: {
      origin: "scan" as const,
      sources: configurationSources({
        "codex.profiles.private.model": "project",
      }),
      validate: true,
    },
    target: DiffTarget.refs({ base: "private" }),
    excludePaths: ["private"],
    scanPrompt: "private",
    safetyIdentifier: "private",
    cyberAccessProgram: "standard" as const,
    failureSeverity: "high" as const,
  };
  const started = scanConfigurationTelemetry(options, overrides);
  const finished = scanConfigurationTelemetry(options, overrides, {
    config: resolveCodexProfile(overrides),
    authentication: {
      method: "api_key",
      source: "private-key",
      verified: false,
    },
  });
  expect(started.runtime).toBeUndefined();
  expect(finished).toMatchObject({
    target: "refs",
    failureSeverity: "high",
    features: { profile: true, validate: true, scanPrompt: true },
    requested: {
      daybreak: true,
      model: "gpt-6.2-sol",
      cyberAccessProgram: "standard",
    },
    runtime: {
      daybreak: false,
      model: "custom",
      providerFamily: "custom",
      reasoningEffort: "custom",
      serviceTier: "custom",
      authMethod: "api_key",
    },
  });
  expect(JSON.stringify([started, finished])).not.toContain("private");
  expect(scanConfigurationTelemetry({}).requested.daybreak).toBeUndefined();
});
