import { expect, test } from "bun:test";
import { zipSync } from "fflate";
import { mkdir, open, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { ownsSource, resolveDependencies } from "../src/dependency-tools.js";
import { mavenPackages } from "../src/installed-maven.js";
import { installedPackages } from "../src/installed-packages.js";
import { osvArchive } from "./support/lead-tools.js";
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

test("inventories bundled JARs in downloaded and installed Jenkins plugins", async () => {
  await using tmp = await scopedTemporaryDirectory("maven-");
  const plugin = zipSync({
    "WEB-INF/lib/codec.jar": zipSync({ [descriptor]: metadata }),
  });
  const locations = ["plugin.hpi", "plugin.jpi"];
  for (const name of [...locations, "plugin.zip"])
    await writeFile(join(tmp.path, name), plugin);
  expect(
    await installedPackages({ repository: tmp.path, excludePaths: [], signal }),
  ).toEqual([{ ...codec, locations }]);
});

test("keeps packaged libraries beside broken nested archives", async () => {
  const jar = zipSync({ [descriptor]: metadata });
  for (const [name, directory] of [
    ["app.war", "WEB-INF/lib"],
    ["app.jar", "BOOT-INF/lib"],
    ["app.ear", "lib"],
    ["app.ear", "APP-INF/lib"],
  ] as const) {
    const archive = zipSync({
      [directory + "/library.jar"]: jar,
      [directory + "/broken.jar"]: Buffer.from("invalid zip"),
    });
    expect(await readArchive(name, archive)).toEqual([codec]);
  }
  expect(await readArchive("app.ear", Buffer.alloc(0))).toEqual([]);
});

test("WebLogic libraries cannot crowd out a WAR's nested Maven metadata", async () => {
  const jar = zipSync({ [descriptor]: metadata });
  const war = zipSync({ "WEB-INF/lib/codec.jar": jar });
  const shared = zipSync({ "other.txt": Buffer.from("utility") });
  const entries = { "APP-INF/lib/utility.jar": shared, "web.war": war };
  // Both outer entries fit. Spending on the shared JAR first would leave
  // too little for the WAR's descendants, even if the WAR came first.
  const budget = war.length + jar.length + metadata.length;
  for (const files of [
    entries,
    Object.fromEntries(Object.entries(entries).reverse()),
  ]) {
    const warnings: string[] = [];
    const pins = await mavenPackages(
      "app.ear",
      Buffer.from(zipSync(files)),
      signal,
      (message) => warnings.push(message),
      budget,
    );
    expect(pins).toEqual([codec]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("app.ear");
  }
});

test("inventories web and EJB modules at the root of an EAR", async () => {
  const jar = zipSync({ [descriptor]: metadata });
  const war = zipSync({ "WEB-INF/lib/codec.jar": jar });
  for (const module of [
    zipSync({ "web.war": war }),
    zipSync({ "ejb.jar": jar }),
  ])
    expect(await readArchive("app.ear", module)).toEqual([codec]);
  // Only an EAR packages its modules this way.
  const modules = zipSync({
    "web.war": war,
    "ejb.jar": jar,
    "APP-INF/lib/codec.jar": jar,
  });
  expect(await readArchive("app.jar", modules)).toEqual([]);
  expect(await readArchive("app.war", modules)).toEqual([]);
  expect(
    await readArchive(
      "app.ear",
      zipSync({
        "custom/web.war": war,
        "custom/ejb.jar": jar,
        "lib/web.war": war,
        "nested.jar": modules,
      }),
    ),
  ).toEqual([]);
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

test("resolves cached Maven source and accepts only files from that release", async () => {
  await using tmp = await scopedTemporaryDirectory("maven-");
  const repository = tmp.path;
  const dir = "target/.m2/repository/org/example/codec/1.2.3.Final/";
  const base = dir + "codec-1.2.3.Final";
  const archive = base + "-sources.jar";
  const root = dir + "src/org/example/";
  await mkdir(join(repository, root), { recursive: true });
  await writeFile(
    join(repository, base + ".pom"),
    "<project><groupId>org.example</groupId><artifactId>codec</artifactId><version>1.2.3.Final</version></project>",
  );
  const shaded = {
    ecosystem: "Maven",
    name: "org.example:other",
    version: "1",
  } as const;
  await writeFile(
    join(repository, base + ".jar"),
    zipSync({
      "META-INF/maven/org.example/other/pom.properties": Buffer.from(
        "groupId=org.example\nartifactId=other\nversion=1",
      ),
    }),
  );
  const files = {
    "org/example/Codec.java": Buffer.from("class Codec {}"),
    "org/example/Decoder.java": Buffer.from("class Decoder {}"),
  };
  await writeFile(join(repository, archive), zipSync(files));
  for (const [path, bytes] of Object.entries(files))
    await writeFile(join(repository, dir + "src", path), bytes);
  const [alert] = await resolveDependencies({
    repository,
    scanDir: repository,
    signal,
    scope: "repository",
    excludePaths: [],
    request: async () =>
      osvArchive({
        id: "GHSA-example",
        affected: [{ package: codec, versions: [codec.version] }],
      }),
    onSources() {},
    async run() {
      throw new Error("Already resolved locally");
    },
  });
  const copy = alert!.copies[0]!;
  expect(copy.source).toBe(root + "Codec.java");
  const file = { repository, path: root + "Decoder.java" };
  expect(await ownsSource(copy, file)).toBe(true);
  expect(
    await ownsSource({ ...shaded, locations: [base + ".jar"] }, file),
  ).toBe(false);
  expect(await ownsSource(copy, { ...file, excludePaths: [archive] })).toBe(
    false,
  );
  expect(await ownsSource(copy, { ...file, excludePaths: [root] })).toBe(false);
  await writeFile(join(repository, file.path), "class Unrelated {}");
  expect(await ownsSource(copy, file)).toBe(false);
  const detached = { repository, path: dir + "sources/Codec.java" };
  expect(await ownsSource({ ...copy, source: detached.path }, detached)).toBe(
    true,
  );
  expect(await ownsSource(copy, detached)).toBe(false);
});

test("distinguishes detached paths from nested Maven cache sources", async () => {
  const cache = ".m2/repository/";
  const detached = (path: string) =>
    ownsSource(
      { ...codec, locations: [], source: path },
      { repository: ".", path },
    );
  expect(await detached(cache.repeat(4096) + "Codec.java")).toBe(true);
  expect(await detached(cache + "src/Codec.java")).toBe(true);
  expect(await detached(cache + cache + "src/Codec.java")).toBe(false);
  expect(await detached(cache + "a\nb/src/Codec.java")).toBe(true);
  expect(await detached(cache + "a\nb/" + cache + "v/src/Codec.java")).toBe(
    false,
  );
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
