import { readdir } from "node:fs/promises";
import { join } from "node:path";

export function pluginContractFiles(contract, validatePath) {
  const publicManifest = ".codex-plugin/plugin.json";
  const { externalOwnedExact, shippedExact } = contract;
  if (
    !Array.isArray(externalOwnedExact) ||
    !externalOwnedExact.every((path) => typeof path === "string") ||
    !Array.isArray(shippedExact) ||
    !shippedExact.every((path) => typeof path === "string")
  ) {
    throw new Error("Plugin projection contract contains invalid paths.");
  }
  if (!externalOwnedExact.includes(publicManifest)) {
    throw new Error(
      "Plugin projection contract must declare the public manifest as externally owned.",
    );
  }

  const files = [
    publicManifest,
    ...shippedExact.filter((path) => !path.startsWith("sdk/")),
  ];
  if (validatePath) files.forEach(validatePath);
  if (new Set(files).size !== files.length) {
    throw new Error("Plugin projection contract contains duplicate paths.");
  }
  return files;
}

export async function bundledPluginFiles(root, prefix = "") {
  const entries = await readdir(join(root, prefix), {
    withFileTypes: true,
  });
  const files = [];
  for (const entry of entries) {
    const path = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isDirectory()) {
      files.push(...(await bundledPluginFiles(root, path)));
    } else if (entry.isFile()) {
      files.push(path);
    } else {
      throw new Error(`Bundled plugin generated an unsafe path: ${path}.`);
    }
  }
  return files.sort();
}
