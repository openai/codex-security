// Add the verified scanner payload to apko's single-platform SPDX document.
import { hash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path/posix";
import { parseArgs } from "node:util";
import { asRecord, canonicalJson } from "../../sdk/typescript/src/record.ts";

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

function stringField(item: unknown, key: string) {
  const value = asRecord(item)?.[key];
  if (typeof value !== "string") throw new Error(`Missing or invalid ${key}`);
  return value;
}

function quote(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (char) => "%" + char.charCodeAt(0).toString(16).toUpperCase(),
  );
}

function library(item: unknown, licenseDeclared: string, purl?: string) {
  const name = stringField(item, "name");
  const versionInfo = stringField(item, "version");
  const reference = {
    referenceCategory: "PACKAGE-MANAGER",
    referenceType: "purl",
    referenceLocator:
      purl ??
      `pkg:npm/${quote(name).replaceAll("%2F", "/")}@${quote(versionInfo)}`,
  };
  return { name, versionInfo, licenseDeclared, externalRefs: [reference] };
}

function archiveChecksum(integrity: string) {
  const digest = Buffer.from(integrity.slice("sha512-".length), "base64");
  const canonical = `sha512-${digest.toString("base64")}`;
  if (digest.length !== 64 || integrity !== canonical)
    throw new Error("Missing or invalid integrity");
  return { algorithm: "SHA512", checksumValue: digest.toString("hex") };
}

function enrich(sbom: Sbom, components: Components) {
  function onlyPackage(key: "name" | "SPDXID", values: string[]) {
    const matches = sbom.packages.filter((pkg) =>
      values.includes(stringField(pkg, key)),
    );
    return matches.length === 1 ? matches[0] : undefined;
  }
  const image = onlyPackage("SPDXID", sbom.documentDescribes);
  const apk = onlyPackage("name", ["codex-security"]);
  if (!image || image.name !== components.image_manifest)
    throw new Error(
      "apko SBOM and payload inventory describe different images",
    );
  if (!apk) throw new Error("Expected one local scanner APK");
  const install = "/usr/lib/codex-security";

  function add(parentId: string | undefined, pkg: Package) {
    if (!parentId) throw new Error(`No containing package for ${pkg.name}`);
    sbom.packages.push({ filesAnalyzed: false, ...pkg });
    sbom.relationships.push({
      spdxElementId: parentId,
      relationshipType: "CONTAINS",
      relatedSpdxElement: pkg.SPDXID,
    });
    return pkg.SPDXID;
  }

  // Use the manifest name for npm aliases and keep each installed path distinct.
  const npmIds = new Map<string, string>();
  for (const [i, item] of components.installed_npm.entries()) {
    const path = resolve(install, stringField(item, "path"));
    const id = add(apk.SPDXID, {
      SPDXID: `SPDXRef-npm-${i}`,
      ...library(item, stringField(item, "license")),
      downloadLocation: stringField(item, "source"),
      sourceInfo: `Installed at ${path}; SHA512 identifies the source archive.`,
      checksums: [archiveChecksum(stringField(item, "integrity"))],
    });
    npmIds.set(path, id);
  }

  const scanner = npmIds.get(`${install}/node_modules/@openai/codex-security`);
  const { bundled_tokenizer: tokenizer = [] } = components;
  for (const [i, item] of tokenizer.entries()) {
    const purl = stringField(item, "purl");
    const license = stringField(item.licenses[0].license, "id");
    add(scanner, {
      SPDXID: `SPDXRef-tokenizer-${i}`,
      ...library(item, license, purl),
      downloadLocation: "NOASSERTION",
      sourceInfo: "Bundled in the SDK embedding tokenizer.",
    });
  }

  for (const [i, item] of components.bundled_native.entries()) {
    const path = resolve(install, stringField(item, "path"));
    const sha256 = stringField(item, "sha256");
    if (!/^[a-f0-9]{64}$/i.test(sha256))
      throw new Error("Missing or invalid sha256");
    // The closest installed package owns the file, including nested packages.
    let parent = dirname(path);
    while (!npmIds.has(parent) && parent !== dirname(parent))
      parent = dirname(parent);
    add(npmIds.get(parent), {
      SPDXID: `SPDXRef-native-${i}`,
      name: basename(path),
      downloadLocation: "NOASSERTION",
      primaryPackagePurpose: "FILE",
      packageFileName: path,
      sourceInfo: stringField(item, "source"),
      checksums: [{ algorithm: "SHA256", checksumValue: sha256 }],
    });
  }

  // Include the original namespace in the digest of this enriched document.
  sbom.creationInfo.creators.push("Tool: codex-security/release-sbom.mts");
  const digest = hash("sha256", canonicalJson(sbom));
  sbom.documentNamespace = `https://github.com/openai/codex-security/spdx/wolfi-${digest}`;
}

const utf8 = new TextDecoder("utf-8", { fatal: true });
function readJson(path: string) {
  return JSON.parse(utf8.decode(readFileSync(path)));
}

const { values, positionals } = parseArgs({
  options: { help: { type: "boolean", short: "h" } },
  allowPositionals: true,
});
const usage =
  "Usage: node docker/wolfi/release-sbom.mts SBOM COMPONENTS DESTINATION";
const [source, inventory, destination] = positionals;
if (values.help) console.log(usage);
else if (!source || !inventory || !destination || positionals.length !== 3) {
  console.error(usage);
  process.exitCode = 2;
} else {
  const sbom: Sbom = readJson(source);
  enrich(sbom, readJson(inventory));
  writeFileSync(destination, JSON.stringify(sbom, null, 2) + "\n");
}
