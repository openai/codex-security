import { expect, test } from "bun:test";
import { zipSync } from "fflate";
import { mkdir, open, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { mavenPackages } from "../src/installed-maven.js";
import { installedPackages } from "../src/installed-packages.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const signal = new AbortController().signal;
const descriptor = "META-INF/maven/org.example/codec/pom.properties";
const metadata = Buffer.from(
  "# generated\r\ngroupId = org.example\r\nartifactId:codec\r\nversion 1.2.3.Final\r\n",
);
const codec = {
  ecosystem: "Maven",
  name: "org.example:codec",
  version: "1.2.3.Final",
} as const;
const pom = "vendor/library/pom.xml";

async function readArchive(name: string, bytes: Uint8Array) {
  await using tmp = await scopedTemporaryDirectory("maven-");
  const path = join(tmp.path, name);
  await writeFile(path, bytes);
  await using file = await open(path, "r");
  const pins = await mavenPackages(name, file.fd, signal);
  // The caller still owns the descriptor, even for malformed archives.
  expect((await file.stat()).size).toBe(bytes.byteLength);
  return pins;
}

test("reads exploded and shaded Maven descriptors without guessing from jar names", async () => {
  expect(await mavenPackages("app/" + descriptor, metadata, signal)).toEqual([
    codec,
  ]);
  const jar = zipSync({
    [descriptor]: metadata,
    "META-INF/maven/org.example/data/pom.properties": Buffer.from(
      "version=4.1\ngroupId=org.example\nartifactId=data",
    ),
    "other/pom.properties": metadata,
    "fixtures/library.jar": zipSync({ [descriptor]: metadata }),
  });
  expect(await readArchive("app-9.9.jar", jar)).toEqual([
    codec,
    { ecosystem: "Maven", name: "org.example:data", version: "4.1" },
  ]);
});

test("keeps packaged libraries beside broken nested archives", async () => {
  const jar = zipSync({ [descriptor]: metadata });
  for (const [name, directory] of [
    ["app.war", "WEB-INF/lib"],
    ["app.jar", "BOOT-INF/lib"],
    ["app.ear", "lib"],
  ] as const) {
    const archive = zipSync({
      [directory + "/library.jar"]: jar,
      [directory + "/broken.jar"]: Buffer.from("invalid zip"),
    });
    expect(await readArchive(name, archive)).toEqual([codec]);
  }
  expect(await readArchive("app.ear", Buffer.alloc(0))).toEqual([]);
});

test("skips corrupt metadata without losing other shaded artifacts", async () => {
  const jar = Buffer.from(
    zipSync(
      {
        "META-INF/maven/org.example/data/pom.properties": Buffer.from(
          "groupId=org.example\nartifactId=data\nversion=4.1",
        ),
        [descriptor]: metadata,
      },
      { level: 0 },
    ),
  );
  // Change a stored version without updating its checksum.
  jar.write("4.2", jar.indexOf("4.1"));
  expect(await readArchive("shaded.jar", jar)).toEqual([codec]);
});

test("inherits only the vendored artifact's missing group and version", async () => {
  const parent =
    "<parent><groupId>org.example</groupId><artifactId>base</artifactId><version>1.2.3.Final</version></parent>";
  const project = (fields: string) =>
    Buffer.from(
      '<project xmlns="http://maven.apache.org/POM/4.0.0">' +
        parent +
        fields +
        "<dependencies><dependency><artifactId>other</artifactId><version>5.0</version></dependency></dependencies></project>",
    );
  expect(
    await mavenPackages(pom, project("<artifactId>codec</artifactId>"), signal),
  ).toEqual([codec]);
  const direct = project(
    "<groupId>org.sample</groupId><artifactId>util</artifactId><version> 2.0 </version>",
  );
  expect(await mavenPackages(pom, direct, signal)).toEqual([
    { ecosystem: "Maven", name: "org.sample:util", version: "2.0" },
  ]);
  expect(await mavenPackages(pom, project(""), signal)).toEqual([]);
  const aggregate = project(
    "<artifactId>bom</artifactId><packaging>pom</packaging>",
  );
  expect(await mavenPackages(pom, aggregate, signal)).toEqual([]);
});

test("ignores unresolved coordinates, malformed XML and external entities", async () => {
  const fields = "<groupId>org.example</groupId><artifactId>codec</artifactId>";
  const external =
    '<!DOCTYPE project [<!ENTITY rev SYSTEM "file:///version">]>';
  for (const xml of [
    "<project>" + fields + "<version>1.2",
    external + "<project>" + fields + "<version>&rev;</version></project>",
    "<project>" + fields + "<version>[1,2)</version></project>",
    "<project>" + fields + "<version>${revision}</version></project>",
  ]) {
    expect(await mavenPackages(pom, Buffer.from(xml), signal)).toEqual([]);
  }
});

test("recognizes a Maven cache POM only with its matching in-scope JAR", async () => {
  await using tmp = await scopedTemporaryDirectory("maven-");
  const dir = ".m2/repository/org/example/codec/1.2.3.Final/";
  const base = dir + "codec-1.2.3.Final";
  await mkdir(join(tmp.path, dir), { recursive: true });
  await writeFile(
    join(tmp.path, base + ".pom"),
    "<project><groupId>org.example</groupId><artifactId>codec</artifactId><version>1.2.3.Final</version></project>",
  );
  const inventory = (excludePaths: string[] = []) =>
    installedPackages({ repository: tmp.path, excludePaths, signal });
  expect(await inventory()).toEqual([]);
  await writeFile(join(tmp.path, base + ".jar"), zipSync({}));
  expect(await inventory()).toEqual([{ ...codec, locations: [base + ".pom"] }]);
  expect(await inventory([base + ".jar"])).toEqual([]);
});

test("propagates cancellation even for invalid archives", async () => {
  await expect(
    mavenPackages(
      "app.jar",
      Buffer.alloc(0),
      AbortSignal.abort(new Error("cancelled")),
    ),
  ).rejects.toThrow("cancelled");
});
