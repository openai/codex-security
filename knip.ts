import { pluginFiles } from "./sdk/typescript/scripts/shared-plugin-modules.mjs";
import type { KnipConfig } from "knip";

const sdk = "sdk/typescript";
const plugin = "plugins/codex-security/mcp-app";

export default {
  include: ["files", "exports"],
  project: [
    `${sdk}/src/**/*.{ts,tsx,js}`,
    `${plugin}/*.ts`,
    `${plugin}/src/**/*.ts`,
    "github-action/src/**/*.ts",
    "!**/*.d.ts",
  ],
  entry: [
    `${sdk}/src/{index,server/api,cli,cli-pre-commit,classify-severity-diagnostics}.ts`,
    `${sdk}/src/{plugin-validation,native-dependency-review}.ts`,
    `${plugin}/{main,helpers-main}.ts`,
    // The Kanban build bundles these entry points separately.
    `${plugin}/src/kanban/{main,index,intent-audit/offline-main}.ts`,
    `${plugin}/src/{helpers/checkmarx/collect,session-decompression,deep-scan/permission-profile-preflight}.ts`,
    `${plugin}/src/{standalone-validation,standalone-dependencies}.ts`,
    // The SDK imports staged copies, so count their plugin originals too.
    ...pluginFiles.map(({ source }) => `${plugin}/${source}`),
    `${sdk}/src/multi-pass/host.ts`,
    // Schema generators load built JS or bundle these sources in memory.
    `${sdk}/src/validation/analyzers/stacks/packet.ts`,
    `${plugin}/src/{artifact-contracts,artifact-schema-loader}.ts`,
    "github-action/src/{entry,post}.ts",
    // The coordinator test fixture bundles this module via esbuild stdin.
    `${plugin}/src/deep-scan/registry.ts`,
    // Count consumers outside the production source trees.
    `${sdk}/tests-ts/**/*.{ts,mts}`,
    `${plugin}/tests/**/*.ts`,
    "github-action/tests/**/*.{ts,mjs}",
    `{${sdk},${plugin},github-action,.github}/scripts/*.{cjs,mjs,mts,ts}`,
    "docker/wolfi/*.mts",
    "evals/*/*.mts",
    "evals/triage-finding/{assertions,scripts}/*.mts",
  ],
  ignore: [
    `${sdk}/src/{models,external-import-models,deep-scan-defaults,default-severity-rubric,artifact-format,contract-values,windows-path}.ts`,
  ],
  // importSource and importPluginSource resolve from the MCP app root, even
  // in nested test helpers. Model literal calls as imports for Knip only.
  paths: { "mcp-test-source/*": [`${plugin}/src/*`] },
  compilers: {
    ts: (source, path) =>
      path.replaceAll("\\", "/").includes(`${plugin}/tests/`)
        ? source.replace(
            /\bimport(?:Plugin)?Source\(\s*(["'])src\//g,
            "import($1mcp-test-source/",
          )
        : source,
  },
} satisfies KnipConfig;
