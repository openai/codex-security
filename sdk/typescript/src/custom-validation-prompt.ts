import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { resolveCodexProfile, type JsonObject } from "./config.js";
import { IncompleteScanError } from "./errors.js";
import { PLUGIN_NAME } from "./runtime.js";

// Review this adapter when the bundled workflows change. Never silently run
// the ordinary validation sequence with a custom-validation request.
const SOURCES = {
  "references/core-scan.md": [
    "322614d51d56639b529ae6ca9d32c6f99f872d07ecc4f77719b6b011162ef108",
    "65b152336a11b032968282a506d06ac98b2fc1c34746a3c4561a832f4750a5cb",
    "7df55b7e77f30788c6cbdc38711537d0ad5ba1b40d651ac1273edbe000649349",
    "1d7598ba1ba7ec5ee0404283a389fd39f88f49e41df420861e8c3a84aef8c012",
    "673c3969704dde0a0c700f5d6b3526c8109170fdbe8877c2eda928203be9582a",
    "fe115014eb0abf7c611ecd3c8e7a5db8a18d26016a4ef5a95def80adc275e81b",
    "288b65546ea059428277c978c0fadb55802abf0fa4d9076135611fab28ee108b",
    "9196dcf24f2904ace31a11a8374191ba5fe9a2ffff1f268eb377a08d0be21e8b",
    "9711fe34719875177ee19d871cbcb8a905794d19060a405b9dcf7b6ad81bf8d5",
    "feb1f7399d7aa14890ccb6096be95cae0c8648cac1a7d069f5f25344766ac8a8",
    "5f174e476e02bcd2bb6617f775d4e28a92065b9ac8ab390f7b22595df17b59e1",
    "102c7ed88d0272277e636c129e9e3aeb9b25ea8a16422beeefa0a862d6636063",
    "433d354ecf45f07bd712ecc71735260b8a836059c0cfa4706c05ca1bd8456fe4",
    "e42a3e44554e9758d4e2abe1a1833404737d28e4f9e303d0f40f1be50921560b",
    "8369f748afa3197efac3df4ff1642ea1ba31868bc144d2bf057e905df01b9a36",
    "07abac7382a66338bfbe3def9a0e89e715a89561332c88ccb4477f97b6e84fe5",
    "0e301a70d9f20acbb797f5eafcac84c09dd0513991714812d5c4f7b1f64a4a89",
    "7690b6c854de07ff15984f6d2c25ddfa1f6ae65f65876cadf2f904054b4f0679",
    "83bafdc4089803e631eaaa86ec57167c7da3f51794514d0dcdb62c5afdced8a7",
    "848eb40d42b0bf9cf21748b9927d031b0461a4443f63e3954139f9801f41c3f6",
    "64d9bd0e1b3d68ad6f55fa1c3131e7457a7ce8992d805038e1de3180ab985617",
  ],
  "skills/security-scan/SKILL.md": [
    "8597df97eb36b761249b2f1e3e343b3fc20856b839f010ef87fc45d517c5ab0c",
    "b6a69658d48fff6979d6690e95d2096da236bb7e51b96ebb4f92102a9863d66c",
    "99cfcbbaa9d5b0450881ec752a116888b05b7fe21ea7af28fd22d088882dcd46",
    "06a52530840184f9cb93120b73d724d54b97ab622a4ed35c4d11c603dcd4d6ee",
  ],
  "skills/security-diff-scan/SKILL.md": [
    "b2f26d94a1baa6e023eb59b1609563bf15c4ddfc4786a6318e9deaa4c2c54551",
    "55427b7360e6b960b78d7d82c04ee909da9e97a6edc4bf605655d199c34ac561",
    "8faf3171b002f6489852b657a12ae10658e8684d6838f51dded32e1147734f43",
    "fab9c451897babe2f1adee1b9e4ae6a3db6e7fb8562f0831be8cbb767a3370be",
    "f57dc821c85c6d9077c41c362cc65c4007a0895483f41021c26400ad316cacad",
    "ef42deb0084bbea3068a17d3a5cae88e25fad3f3fbe7e1506998b647383a1e84",
    "c4877a648fed51c49469f3fae24953188a0bdc9af79946fe784f90a68da11e1f",
    "b271cf722f3c552cc893b1bb5f89492b8e9950e0437da83bee77300f94acd6d7",
    "0ec82562b667daa8d19e1a6ecb550bdead7f4f7ef83d2a63d91e750f24f0e4d5",
    "09232fd5d96cfed2a5bdccd176c09b7e9ca53ebd7ac136d283bec884fde94b0d",
    "080d7247a2654ddd1e9be9f8b902b9b69d460e1282696722da0090b895a0c25a",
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
  "Leave credential status out of provisional titles and summaries. Keep any supplied status evidence in provisional validation as context for the custom workflow. Preserve every surviving source-backed candidate as a provisional finding, including its identity, source locations, evidence, counterevidence, and preliminary assessments. Assemble unsealed scan-manifest.json and findings.json using <plugin_dir>/examples/completed-scan/ and <plugin_dir>/schemas/ as shape references. Put candidate dispositions and pending work in scan.reviewState. Set scan.scope.validationMode to custom_pending and put each finding's matching review-state surface IDs in extensions.customValidationSurfaceIds. Every reported review-state surface must have a candidate. When source discovery finishes and a bound semantic draft tool is available, submit an accepted final source-discovery draft with complete: true, preserving the provisional findings, reviewState, threat model, and custom_pending validation mode. This marks source discovery finished; it does not claim custom validation has occurred or seal the scan. Keep complete: false when requested source review remains unfinished. Verify both files exist, then return control to the SDK without invoking validation or attack-path skills, running application code, sealing files, generating a report, or calling a scan completion tool or helper.";

async function source(pluginRoot: string, name: keyof typeof SOURCES) {
  const text = (await readFile(join(pluginRoot, name), "utf8")).replaceAll(
    "\r\n",
    "\n",
  );
  const digest = createHash("sha256").update(text).digest("hex");
  if (!SOURCES[name].includes(digest)) {
    throw new IncompleteScanError(
      `Custom validation is incompatible with the installed plugin workflow (${name}). Update the SDK and plugin together. Default validation was not started.`,
    );
  }
  return text;
}

function step(text: string, number: number): string {
  return text.match(new RegExp(`^${number}\\. (.+)$`, "m"))![1]!;
}

async function legacyDiscoveryPrompt(pluginRoot: string) {
  const [skill, core] = await Promise.all([
    source(pluginRoot, "skills/security-scan/SKILL.md"),
    source(pluginRoot, "references/core-scan.md"),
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
): Promise<string> {
  let workflow: string;
  if (skillName === "security-scan") {
    workflow = standardHandoff
      ? [
          "Use <plugin_dir>/references/core-scan.md for source discovery. This caller supplies the validation handoff: the SDK runs independent final validation in a separate turn. Check source evidence and counterevidence now, but do not run the default validation pass.",
          "Keep any supplied investigation time allowance unchanged. Only for an explicit time request with no existing allowance, render <plugin_dir>/references/investigation-time-budget.md once before source review.",
          HANDOFF,
        ].join("\n\n")
      : await legacyDiscoveryPrompt(pluginRoot);
  } else if (skillName === "security-diff-scan") {
    const skill = await source(
      pluginRoot,
      "skills/security-diff-scan/SKILL.md",
    );
    workflow = [
      skill.slice(skill.indexOf("## Setup"), skill.indexOf("\n4. ")),
      `4. ${HANDOFF}`,
    ].join("\n\n");
  } else {
    throw new IncompleteScanError(
      "Custom validation is not supported for this scan workflow.",
    );
  }
  return [
    "Follow this SDK-owned discovery workflow, derived from the installed plugin. It replaces the ordinary top-level scan skill for this turn. The SDK owns the separate custom validation pass and all completion. <plugin_dir> is CODEX_SECURITY_PLUGIN_ROOT; other bare reference filenames are relative to its references directory.",
    workflow.replaceAll("../../references/", "<plugin_dir>/references/"),
  ].join("\n\n");
}

export async function customValidationConfig(
  config: JsonObject,
  pluginRoot: string,
): Promise<JsonObject> {
  config = resolveCodexProfile(config);
  const manifest = JSON.parse(
    await readFile(join(pluginRoot, ".mcp.json"), "utf8"),
  );
  const server = manifest.mcpServers[PLUGIN_NAME];
  const servers = (config["mcp_servers"] ?? {}) as JsonObject;
  const configured = (servers[PLUGIN_NAME] ?? {}) as JsonObject;
  // The pinned Codex applies this per-invocation server entry ahead of the
  // installed plugin. Plugin-specific command-line policy overrides do not.
  return {
    ...config,
    mcp_servers: {
      ...servers,
      [PLUGIN_NAME]: {
        ...server,
        ...configured,
        cwd: resolve(
          pluginRoot,
          (configured["cwd"] as string | undefined) ?? server.cwd ?? ".",
        ),
        disabled_tools: [
          ...new Set([
            ...(server.disabled_tools ?? []),
            ...((configured["disabled_tools"] ?? []) as string[]),
            ...DISABLED_TOOLS,
          ]),
        ],
      },
    },
  };
}
