// Prepare an npm ci consumer with a local scanner and the exact locked graph.
import assert from "node:assert/strict";
import { hash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

export function prepareReleasePackage(archive, runtimeLock, directory) {
  const original = readFileSync(runtimeLock);
  const lock = JSON.parse(original.toString("utf8"));
  const packages = lock.packages;
  const key = "node_modules/@openai/codex-security";
  const bytes = readFileSync(archive);
  assert.equal(
    packages[key]?.integrity,
    "sha512-" + hash("sha512", bytes, "base64"),
    "Scanner archive differs from the release runtime lock",
  );

  const local = join(directory, "scanner.tgz");
  if (resolve(archive) !== resolve(local)) writeFileSync(local, bytes);
  lock.packages = {
    ...packages,
    [key]: { ...packages[key], resolved: "file:scanner.tgz" },
  };
  writeFileSync(join(directory, "package.json"), JSON.stringify(packages[""]));
  writeFileSync(join(directory, "package-lock.json"), JSON.stringify(lock));
  return { original, packages };
}

if (import.meta.main ?? import.meta.filename === process.argv[1])
  prepareReleasePackage(...process.argv.slice(2));
