import { fileURLToPath } from "node:url";
import { isAbsolute } from "node:path";
import { snapshotWorkerEnvironment } from "./deep-scan/executor.js";
import { trustedSandboxState } from "./deep-scan/parent-sandbox.js";
import { withPreflightClient } from "./deep-scan/permission-profile-preflight.js";
import { asRecord } from "./record.js";
import {
  readScanModels,
  scanModelAdvice,
  type CatalogModel,
} from "./scan-model-advice.js";

export async function scanModelCatalog(extra: { signal: AbortSignal }) {
  const { signal } = extra;
  signal.throwIfAborted();
  try {
    const { sandboxCwd } = trustedSandboxState(extra);
    if (typeof sandboxCwd !== "string") return;
    const cwd = sandboxCwd.startsWith("file:")
      ? fileURLToPath(sandboxCwd)
      : sandboxCwd;
    if (!isAbsolute(cwd)) return;
    const env = await snapshotWorkerEnvironment();
    // An optional advisory must never fall back to an executable in the target.
    const codexPath = env.CODEX_CLI_PATH;
    if (!codexPath || !isAbsolute(codexPath)) return;
    return await withPreflightClient(
      {
        codexPath,
        cwd,
        env,
        configOverrides: ["features.plugins=false"],
        context: "scan-catalog",
        // An unavailable picker must not stall a scan.
        signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
      },
      async (client) => {
        const account = await client.request("account/read", {
          refreshToken: false,
        });
        if (asRecord(account.account)?.type !== "chatgpt") return;
        const { config } = await client.request("config/read", {
          cwd,
          includeLayers: false,
        });
        const settings = asRecord(config);
        if (!settings) return;
        const profile =
          typeof settings.profile === "string"
            ? asRecord(asRecord(settings.profiles)?.[settings.profile])
            : undefined;
        if (
          (profile?.model_provider ?? settings.model_provider ?? "openai") !==
            "openai" ||
          (profile?.model_catalog_json ?? settings.model_catalog_json) != null
        )
          return;
        return readScanModels(
          (method, params) => client.request(method, params),
          (profile?.daybreak ?? settings.daybreak) === true,
        );
      },
    );
  } catch {
    // Catalog failures are advisory. A canceled invocation must still stop.
    signal.throwIfAborted();
  }
}

export function scanModelGuidance(
  settings: { model?: string; reasoningEffort?: string },
  catalog?: readonly CatalogModel[],
) {
  const { warning, upgrade, xhigh } = scanModelAdvice(settings, catalog);
  const lines = [
    `Current scan model: ${settings.model ?? "unknown"}. Current reasoning effort: ${settings.reasoningEffort ?? "unknown"}.`,
  ];
  if (!catalog)
    lines.push("Catalog unavailable. Do not infer model availability.");
  const advice = [
    warning,
    upgrade &&
      `A newer recommended model, ${upgrade}, is available in your Codex model catalog.`,
  ].filter(Boolean);
  const suggestion = [
    upgrade,
    xhigh &&
      (xhigh === "unknown"
        ? "xhigh reasoning if your model supports it"
        : "xhigh reasoning"),
  ]
    .filter(Boolean)
    .join(" with ");
  if (suggestion) {
    lines.push(
      "For a new desktop scan in chat, ask once in a blocking input form and wait for an explicit choice before starting:",
      [
        ...advice,
        `For the best scanning results, would you like to use ${suggestion}? You can change the model or reasoning selector, or keep going with your current settings.`,
      ].join(" "),
      "For a headless or already launched scan, send this advisory once and continue:",
      [
        ...advice,
        `For the best scanning results, consider using ${suggestion}.`,
      ].join(" "),
    );
  } else if (warning) {
    lines.push(
      "Show this warning once and continue without requesting input:",
      warning,
    );
  }
  return lines.join("\n");
}
