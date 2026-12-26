import { existsSync, readFileSync } from "node:fs";
import type { KnipConfig } from "knip";

const sdk = "sdk/typescript";
const plugin = "plugins/codex-security/mcp-app";

// sync-patchflow stages these plugin modules in the SDK. Knip sees the two
// paths as different files, so treat the originals as entry points.
const staged = readFileSync(
  new URL("./sdk/typescript/.gitignore", import.meta.url),
  "utf8",
)
  .split(/\r?\n/)
  .filter((path) => path.startsWith("/src/") && path.endsWith(".ts"))
  .map((path) => plugin + path)
  .filter((path) => existsSync(new URL(path, import.meta.url)));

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
    `${plugin}/src/{helpers/checkmarx/collect,session-decompression,deep-scan/permission-profile-preflight}.ts`,
    `${plugin}/src/{standalone-validation,standalone-dependencies}.ts`,
    ...staged,
    `${sdk}/src/multi-pass/host.ts`,
    // Schema generators load built JS or bundle these sources in memory.
    `${sdk}/src/validation/analyzers/stacks/packet.ts`,
    `${plugin}/src/{artifact-contracts,artifact-schema-loader,artifact-format,contract-values,windows-path}.ts`,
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
    `${plugin}/src/models.ts`,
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
