// Add the verified scanner payload to apko's single-platform SPDX document.
import { hash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path/posix";
import { parseArgs } from "node:util";
import { canonicalJson, isRecord } from "../../sdk/typescript/src/record.ts";

type Package = { SPDXID: string; name: string; [key: string]: unknown };
interface Sbom {
  documentNamespace: string;
  documentDescribes: string[];
  creationInfo: { creators: string[] };
  packages: Package[];
  relationships: {
    spdxElementId: string;
    relationshipType: string;
    relatedSpdxElement: string;
  }[];
}

interface Components {
  image_manifest: string;
  installed_npm: unknown[];
  bundled_tokenizer?: { licenses: [{ license: unknown }] }[];
  bundled_native: unknown[];
}

function requireFields<K extends string>(
  item: unknown,
  ...keys: K[]
): asserts item is Record<K, string> {
  for (const key of keys) {
    if (!isRecord(item) || typeof item[key] !== "string")
      throw new Error(`Missing or invalid ${key}`);
  }
}

function quote(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (char) => "%" + char.charCodeAt(0).toString(16).toUpperCase(),
  );
}

function library(item: unknown, licenseDeclared: string, purl?: string) {
  requireFields(item, "name", "version");
  const { name, version } = item;
  const referenceLocator =
    purl ?? `pkg:npm/${quote(name).replaceAll("%2F", "/")}@${quote(version)}`;
  return {
    name,
    versionInfo: version,
    licenseDeclared,
    externalRefs: [
      {
        referenceCategory: "PACKAGE-MANAGER",
        referenceType: "purl",
        referenceLocator,
      },
    ],
  };
}

function archiveChecksum(integrity: string) {
  const digest = Buffer.from(integrity.slice("sha512-".length), "base64");
  if (
    digest.length !== 64 ||
    integrity !== `sha512-${digest.toString("base64")}`
  )
    throw new Error("Missing or invalid integrity");
  return { algorithm: "SHA512", checksumValue: digest.toString("hex") };
}

function enrich(sbom: Sbom, components: Components) {
  for (const pkg of sbom.packages) requireFields(pkg, "SPDXID", "name");
  const [image, extraImage] = sbom.packages.filter((p) =>
    sbom.documentDescribes.includes(p.SPDXID),
  );
  if (!image || extraImage || image.name !== components.image_manifest)
    throw new Error(
      "apko SBOM and payload inventory describe different images",
    );
  const [apk, extraApk] = sbom.packages.filter(
    (p) => p.name === "codex-security",
  );
  if (!apk || extraApk) throw new Error("Expected one local scanner APK");
  const install = "/usr/lib/codex-security";

  function add(parentId: string | undefined, pkg: Package) {
    if (!parentId) throw new Error(`No containing package for ${pkg.name}`);
    sbom.packages.push({ filesAnalyzed: false, ...pkg });
    sbom.relationships.push({
      spdxElementId: parentId,
      relationshipType: "CONTAINS",
      relatedSpdxElement: pkg.SPDXID,
    });
  }

  // Use the manifest name for npm aliases and keep each installed path distinct.
  const npmIds = new Map<string, string>();
  for (const [i, item] of components.installed_npm.entries()) {
    requireFields(item, "path", "license", "source", "integrity");
    const id = `SPDXRef-npm-${i}`;
    npmIds.set(item.path, id);
    add(apk.SPDXID, {
      SPDXID: id,
      ...library(item, item.license),
      downloadLocation: item.source,
      sourceInfo: `Installed at ${join(install, item.path)}; SHA512 identifies the source archive.`,
      checksums: [archiveChecksum(item.integrity)],
    });
  }

  const scanner = npmIds.get("node_modules/@openai/codex-security");
  const { bundled_tokenizer: tokenizer = [] } = components;
  for (const [i, item] of tokenizer.entries()) {
    requireFields(item, "purl");
    const license = item.licenses[0].license;
    requireFields(license, "id");
    add(scanner, {
      SPDXID: `SPDXRef-tokenizer-${i}`,
      ...library(item, license.id, item.purl),
      downloadLocation: "NOASSERTION",
      sourceInfo: "Bundled in the SDK embedding tokenizer.",
    });
  }

  for (const [i, item] of components.bundled_native.entries()) {
    requireFields(item, "path", "source", "sha256");
    if (!/^[a-f0-9]{64}$/i.test(item.sha256))
      throw new Error("Missing or invalid sha256");
    // The closest installed package owns the file, including nested packages.
    let parent = dirname(item.path);
    while (!npmIds.has(parent) && parent !== dirname(parent))
      parent = dirname(parent);
    add(npmIds.get(parent), {
      SPDXID: `SPDXRef-native-${i}`,
      name: basename(item.path),
      downloadLocation: "NOASSERTION",
      primaryPackagePurpose: "FILE",
      packageFileName: join(install, item.path),
      sourceInfo: item.source,
      checksums: [{ algorithm: "SHA256", checksumValue: item.sha256 }],
    });
  }

  // Include the original namespace in the digest of this enriched document.
  sbom.creationInfo.creators.push("Tool: codex-security/release-sbom.mts");
  const digest = hash("sha256", canonicalJson(sbom));
  sbom.documentNamespace = `https://github.com/openai/codex-security/spdx/wolfi-${digest}`;
}

const { values, positionals } = parseArgs({
  options: { help: { type: "boolean", short: "h" } },
  allowPositionals: true,
});
const usage =
  "Usage: node docker/wolfi/release-sbom.mts SBOM COMPONENTS DESTINATION";
if (values.help) {
  console.log(usage);
  process.exit(0);
}
const [source, inventory, destination] = positionals;
if (!source || !inventory || !destination || positionals.length !== 3) {
  console.error(usage);
  process.exit(2);
}
function readJson(path: string) {
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(path)),
  );
}
const sbom: Sbom = readJson(source);
enrich(sbom, readJson(inventory));
writeFileSync(destination, JSON.stringify(sbom, null, 2) + "\n");
