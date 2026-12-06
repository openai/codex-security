// Add the verified scanner payload to apko's single-platform SPDX document.
import { hash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path/posix";
import { parseArgs } from "node:util";
import { canonicalJson } from "../../sdk/typescript/src/record.ts";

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
  installed_npm: {
    path: string;
    name: string;
    version: string;
    source: string;
    license: string;
    integrity: string;
  }[];
  bundled_tokenizer?: {
    name: string;
    version: string;
    licenses: [{ license: { id: string } }];
    purl: string;
  }[];
  bundled_native: { path: string; source: string; sha256: string }[];
}

function quote(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (char) => "%" + char.charCodeAt(0).toString(16).toUpperCase(),
  );
}

function purlRef(referenceLocator: string) {
  return {
    referenceCategory: "PACKAGE-MANAGER",
    referenceType: "purl",
    referenceLocator,
  };
}

function archiveChecksum(integrity: string) {
  const data = integrity.replace(/^sha512-/, "");
  const digest = Buffer.from(data, "base64");
  if (digest.toString("base64") !== data)
    throw new Error("Invalid base64 in npm integrity");
  return { algorithm: "SHA512", checksumValue: digest.toString("hex") };
}

function enrich(sbom: Sbom, components: Components) {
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
    const { name, version, path } = item;
    const id = `SPDXRef-npm-${i}`;
    npmIds.set(path, id);
    const purl = `pkg:npm/${quote(name).replaceAll("%2F", "/")}@${quote(version)}`;
    add(apk.SPDXID, {
      SPDXID: id,
      name,
      versionInfo: version,
      downloadLocation: item.source,
      licenseDeclared: item.license,
      sourceInfo: `Installed at ${join(install, path)}; SHA512 identifies the source archive.`,
      checksums: [archiveChecksum(item.integrity)],
      externalRefs: [purlRef(purl)],
    });
  }

  const scanner = npmIds.get("node_modules/@openai/codex-security");
  for (const [i, item] of (components.bundled_tokenizer ?? []).entries()) {
    add(scanner, {
      SPDXID: `SPDXRef-tokenizer-${i}`,
      name: item.name,
      versionInfo: item.version,
      downloadLocation: "NOASSERTION",
      licenseDeclared: item.licenses[0].license.id,
      sourceInfo: "Bundled in the SDK embedding tokenizer.",
      externalRefs: [purlRef(item.purl)],
    });
  }

  for (const [i, item] of components.bundled_native.entries()) {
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
