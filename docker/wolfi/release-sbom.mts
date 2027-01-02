// Add the verified scanner payload to apko's single-platform SPDX document.
import { archiveChecksum, INSTALL, SCANNER } from "./payload/metadata.mts";
import { hash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path/posix";
import { parseArgs } from "node:util";
import { asRecord, canonicalJson } from "../../sdk/typescript/src/record.ts";

type Package = { SPDXID: string; name: string; [key: string]: unknown };

function arrayField(item: unknown, key: string): unknown[] {
  const value = asRecord(item)?.[key];
  if (!Array.isArray(value)) throw new Error(`Missing or invalid ${key}`);
  return value;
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
      `pkg:npm/${name.split("/").map(quote).join("/")}@${quote(versionInfo)}`,
  };
  return { name, versionInfo, licenseDeclared, externalRefs: [reference] };
}

function enrich(
  sbom: Record<string, unknown>,
  components: Record<string, unknown>,
) {
  const describes = arrayField(sbom, "documentDescribes");
  if (!describes.every((id) => typeof id === "string"))
    throw new Error("Invalid documentDescribes");
  const packages = arrayField(sbom, "packages");
  const relationships = arrayField(sbom, "relationships");
  const images = packages.filter((pkg) =>
    describes.includes(stringField(pkg, "SPDXID")),
  );
  if (
    images.length !== 1 ||
    stringField(images[0], "name") !== components["image_manifest"]
  )
    throw new Error(
      "apko SBOM and payload inventory describe different images",
    );
  const apks = packages.filter(
    (pkg) => stringField(pkg, "name") === "codex-security",
  );
  if (apks.length !== 1) throw new Error("Expected one local scanner APK");
  const apkId = stringField(apks[0], "SPDXID");
  const install = "/" + INSTALL;
  const defaults = { filesAnalyzed: false, downloadLocation: "NOASSERTION" };

  function add(parentId: string | undefined, pkg: Package) {
    if (!parentId) throw new Error(`No containing package for ${pkg.name}`);
    packages.push({ ...defaults, ...pkg });
    relationships.push({
      spdxElementId: parentId,
      relationshipType: "CONTAINS",
      relatedSpdxElement: pkg.SPDXID,
    });
    return pkg.SPDXID;
  }

  // Use the manifest name for npm aliases and keep each installed path distinct.
  const npmIds = new Map<string, string>();
  for (const [i, item] of arrayField(components, "installed_npm").entries()) {
    const path = resolve(install, stringField(item, "path"));
    const id = add(apkId, {
      SPDXID: `SPDXRef-npm-${i}`,
      ...library(item, stringField(item, "license")),
      downloadLocation: stringField(item, "source"),
      sourceInfo: `Installed at ${path}; SHA512 identifies the source archive.`,
      checksums: [archiveChecksum(stringField(item, "integrity"))],
    });
    npmIds.set(path, id);
  }

  const scanner = npmIds.get(install + "/" + SCANNER);
  const tokenizer =
    components["bundled_tokenizer"] === undefined
      ? []
      : arrayField(components, "bundled_tokenizer");
  for (const [i, item] of tokenizer.entries()) {
    const license = stringField(
      asRecord(arrayField(item, "licenses")[0])?.["license"],
      "id",
    );
    add(scanner, {
      SPDXID: `SPDXRef-tokenizer-${i}`,
      ...library(item, license, stringField(item, "purl")),
      sourceInfo: "Bundled in the SDK embedding tokenizer.",
    });
  }

  for (const [i, item] of arrayField(components, "bundled_native").entries()) {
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
      primaryPackagePurpose: "FILE",
      packageFileName: path,
      sourceInfo: stringField(item, "source"),
      checksums: [{ algorithm: "SHA256", checksumValue: sha256 }],
    });
  }

  // Include the original namespace in the digest of this enriched document.
  arrayField(sbom["creationInfo"], "creators").push(
    "Tool: codex-security/release-sbom.mts",
  );
  const digest = hash("sha256", canonicalJson(sbom));
  sbom["documentNamespace"] =
    `https://github.com/openai/codex-security/spdx/wolfi-${digest}`;
}

const utf8 = new TextDecoder("utf-8", { fatal: true });
function readJson(path: string) {
  const document = asRecord(JSON.parse(utf8.decode(readFileSync(path))));
  if (!document) throw new Error("Expected a JSON document");
  return document;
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
  const sbom = readJson(source);
  enrich(sbom, readJson(inventory));
  writeFileSync(destination, JSON.stringify(sbom, null, 2) + "\n");
}
