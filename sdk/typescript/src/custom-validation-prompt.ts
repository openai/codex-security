import { hash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { z } from "zod";
import {
  isConfigTable,
  resolveCodexProfile,
  type JsonObject,
} from "./config.js";
import { asRecord } from "./record.js";
import { ConfigurationError, IncompleteScanError } from "./errors.js";
import { PLUGIN_NAME } from "./runtime.js";

// Review this adapter when the bundled workflows change. Never silently run
// the ordinary validation sequence with a custom-validation request.
const SOURCES = {
  "references/core-scan.md": [
    "c11d28fdef004b009282e83fa9616bd933c00a613b44c8be55b88b028bfac07d",
    "9196dcf24f2904ace31a11a8374191ba5fe9a2ffff1f268eb377a08d0be21e8b",
    "07abac7382a66338bfbe3def9a0e89e715a89561332c88ccb4477f97b6e84fe5",
    "0e301a70d9f20acbb797f5eafcac84c09dd0513991714812d5c4f7b1f64a4a89",
    "7690b6c854de07ff15984f6d2c25ddfa1f6ae65f65876cadf2f904054b4f0679",
    "83bafdc4089803e631eaaa86ec57167c7da3f51794514d0dcdb62c5afdced8a7",
    "848eb40d42b0bf9cf21748b9927d031b0461a4443f63e3954139f9801f41c3f6",
    "64d9bd0e1b3d68ad6f55fa1c3131e7457a7ce8992d805038e1de3180ab985617",
  ],
  "skills/security-scan/SKILL.md": [
    "d111fc725536a47f353c1ed51f6ac318d8a4085888e40909d2c3d1256a8a680d",
    "8597df97eb36b761249b2f1e3e343b3fc20856b839f010ef87fc45d517c5ab0c",
    "b6a69658d48fff6979d6690e95d2096da236bb7e51b96ebb4f92102a9863d66c",
    "99cfcbbaa9d5b0450881ec752a116888b05b7fe21ea7af28fd22d088882dcd46",
    "06a52530840184f9cb93120b73d724d54b97ab622a4ed35c4d11c603dcd4d6ee",
  ],
  "skills/security-diff-scan/SKILL.md": [
    "6cd318dd60f04fbfc3f506b892d916067dbf4cfa273e201349b81050d66be702",
    "2b15b0fa9cece35f0eecf8c2260b35a7af512512df779089d711b6183b07de7e",
    "ae993ea6c4f30a7b4b56455a35447f0aa7e1a0d5b0b2e8874d692259cfb6efba",
    "9dc01a3038baa9f5a2d30376ea4eb203fe207bc812959dc0ac10a6ef4c161652",
    "ef42deb0084bbea3068a17d3a5cae88e25fad3f3fbe7e1506998b647383a1e84",
    "09232fd5d96cfed2a5bdccd176c09b7e9ca53ebd7ac136d283bec884fde94b0d",
    "080d7247a2654ddd1e9be9f8b902b9b69d460e1282696722da0090b895a0c25a",
    "26def7d9f9b596dfb36706aa81f0ff3d4d0257f1a9f111d7db945f6803c11482",
  ],
};

const DISABLED_TOOLS = [
  "start_codex_security_standard_scan",
  "start_codex_security_prompt_only_scan",
  "start_codex_security_deep_scan",
  "complete_codex_security_scan",
  "record_codex_security_candidate_validations",
  "record_candidate_attack_paths",
];

const HANDOFF =
  "Preserve every surviving source-backed candidate as a provisional finding, including its identity, source locations, evidence, counterevidence, and preliminary assessments. Assemble unsealed scan-manifest.json and findings.json using <plugin_dir>/examples/completed-scan/ and <plugin_dir>/schemas/ as shape references. Put candidate dispositions and pending work in scan.reviewState. Set scan.scope.validationMode to custom_pending and put each finding's matching review-state surface IDs in extensions.customValidationSurfaceIds. Every reported review-state surface must have a candidate. When source discovery finishes and a bound semantic draft tool is available, submit an accepted final source-discovery draft with complete: true, preserving the provisional findings, reviewState, threat model, and custom_pending validation mode. This marks source discovery finished; it does not claim custom validation has occurred or seal the scan. Keep complete: false when requested source review remains unfinished. Verify both files exist, then return control to the SDK without invoking validation or attack-path skills, running application code, sealing files, generating a report, or calling a scan completion tool or helper.";

function step(text: string, number: number): string {
  return text.match(new RegExp(`^${number}\\. (.+)$`, "m"))![1]!;
}

async function legacyDiscoveryPrompt(
  source: (name: keyof typeof SOURCES) => Promise<string>,
) {
  const [skill, core] = await Promise.all([
    source("skills/security-scan/SKILL.md"),
    source("references/core-scan.md"),
  ]);
  const discovery = core
    .replace(
      /^7\. .+$/m,
      "7. Retain the combined source-backed candidates and their existing evidence. The SDK will run independent final validation in a separate turn.",
    )
    .replace(
      /^Keep discovery, validation, and attack-path reasoning.+$/m,
      "Keep source-evidence and counterevidence checks within discovery. Do not run an independent final validation pass or invoke separate phase skills.",
    )
    .replace(
      "reconcile their evidence and submit the result;",
      "reconcile their evidence and preserve provisional candidates through the SDK-owned discovery handoff;",
    );
  return [
    skill.slice(
      skill.indexOf("## Host And Setup"),
      skill.indexOf("## Workflow"),
    ),
    "## Discovery workflow",
    `1. ${step(skill, 1)}`,
    "2. Perform the embedded core discovery workflow below. Do not reload the ordinary core-scan.md or top-level security-scan skill.",
    `3. ${step(skill, 3).slice(step(skill, 3).indexOf("For an SDK-owned scan with a bound semantic draft tool,"))}`,
    `4. ${HANDOFF}`,
    "## Embedded core discovery workflow",
    discovery,
  ].join("\n\n");
}

export async function customDiscoveryPrompt(
  pluginRoot: string,
  skillName: string,
  standardHandoff: boolean,
) {
  const sourceDigests: Record<string, string> = {};
  async function source(name: keyof typeof SOURCES) {
    const bytes = await readFile(join(pluginRoot, name));
    const text = bytes.toString("utf8").replaceAll("\r\n", "\n");
    if (!SOURCES[name].includes(hash("sha256", text))) {
      throw new IncompleteScanError(
        `Custom validation is incompatible with the installed plugin workflow (${name}). Update the SDK and plugin together. Default validation was not started.`,
      );
    }
    sourceDigests[name] = hash("sha256", bytes);
    return text;
  }

  let workflow: string;
  if (skillName === "security-scan") {
    if (standardHandoff) {
      // The modular prompt references these files directly; retain their registration snapshots.
      const paths = [
        "references/core-scan.md",
        "references/investigation-time-budget.md",
      ];
      const files = await Promise.allSettled(
        paths.map((name) => readFile(join(pluginRoot, name))),
      );
      if (files.every((file) => file.status === "fulfilled")) {
        for (const [index, file] of files.entries())
          sourceDigests[paths[index]!] = hash("sha256", file.value);
      }
      workflow = [
        "Use <plugin_dir>/references/core-scan.md for source discovery. This caller supplies the validation handoff: the SDK runs independent final validation in a separate turn. Check source evidence and counterevidence now, but do not run the default validation pass.",
        "Keep any supplied investigation time allowance unchanged. Only for an explicit time request with no existing allowance, render <plugin_dir>/references/investigation-time-budget.md once before source review.",
        HANDOFF,
      ].join("\n\n");
    } else {
      workflow = await legacyDiscoveryPrompt(source);
    }
  } else if (skillName === "security-diff-scan") {
    const skill = await source("skills/security-diff-scan/SKILL.md");
    workflow = [
      skill.slice(skill.indexOf("## Setup"), skill.indexOf("\n4. ")),
      `4. ${HANDOFF}`,
    ].join("\n\n");
  } else {
    throw new IncompleteScanError(
      "Custom validation is not supported for this scan workflow.",
    );
  }
  const prompt = [
    "Follow this SDK-owned discovery workflow, derived from the installed plugin. It replaces the ordinary top-level scan skill for this turn. The SDK owns the separate custom validation pass and all completion. <plugin_dir> is CODEX_SECURITY_PLUGIN_ROOT; other bare reference filenames are relative to its references directory.",
    workflow.replaceAll("../../references/", "<plugin_dir>/references/"),
  ].join("\n\n");
  return { prompt, sourceDigests };
}

const validationServer = z.object({
  cwd: z.string().optional(),
  disabled_tools: z.array(z.string()).optional(),
});

export async function customValidationConfig(
  config: JsonObject,
  pluginRoot: string,
): Promise<JsonObject> {
  config = resolveCodexProfile(config);
  const manifest = asRecord(
    JSON.parse(await readFile(join(pluginRoot, ".mcp.json"), "utf8")),
  );
  const server = asRecord(manifest?.["mcpServers"])?.[PLUGIN_NAME];
  if (!isConfigTable(server) || !validationServer.validate(server))
    throw new ConfigurationError(
      "Invalid custom validation plugin MCP server.",
    );
  const servers = config["mcp_servers"] ?? {};
  if (!isConfigTable(servers))
    throw new ConfigurationError("Invalid custom validation MCP server table.");
  const configured = servers[PLUGIN_NAME] ?? {};
  if (!isConfigTable(configured) || !validationServer.validate(configured))
    throw new ConfigurationError(
      "Invalid custom validation MCP server settings.",
    );
  // The pinned Codex applies this per-invocation server entry ahead of the
  // installed plugin. Plugin-specific command-line policy overrides do not.
  return {
    ...config,
    mcp_servers: {
      ...servers,
      [PLUGIN_NAME]: {
        ...server,
        ...configured,
        cwd: resolve(pluginRoot, configured.cwd ?? server.cwd ?? "."),
        disabled_tools: [
          ...new Set([
            ...(server.disabled_tools ?? []),
            ...(configured.disabled_tools ?? []),
            ...DISABLED_TOOLS,
          ]),
        ],
      },
    },
  };
}
