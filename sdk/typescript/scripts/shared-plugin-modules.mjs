import { stagedModules } from "./package-dist-files.mjs";

export const pluginFiles = stagedModules.map((name) => ({
  source: `src/${name === "deep-scan-defaults" ? "deep-scan-settings" : name}.ts`,
  destination: `src/${name}.ts`,
}));
