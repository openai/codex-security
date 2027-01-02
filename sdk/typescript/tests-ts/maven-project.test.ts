import { expect, test } from "bun:test";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { parseProject, projectDependencies } from "../src/maven-project.js";
import { installedPackages } from "../src/installed-packages.js";
import { scopedTemporaryDirectory } from "./support/temporary-directories.js";

const dependency = (artifact: string, version = "", extra = "") =>
  `<dependency><groupId>org.example</groupId><artifactId>${artifact}</artifactId>` +
  (version && `<version>${version}</version>`) +
  `${extra}</dependency>`;
const pom = (artifact: string, body: string) =>
  `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>${artifact}</artifactId><version>1.0</version>${body}</project>`;
const parent = (path?: string, version = "1.0") =>
  `<parent><groupId>com.acme</groupId><artifactId>root</artifactId><version>${version}</version>${path === undefined ? "" : `<relativePath>${path}</relativePath>`}</parent>`;
const dependencies = (...entries: string[]) =>
  `<dependencies>${entries.join("")}</dependencies>`;
const managed = (...entries: string[]) =>
  `<dependencyManagement>${dependencies(...entries)}</dependencyManagement>`;
const modules = (...paths: string[]) =>
  `<packaging>pom</packaging><modules>${paths.map((path) => `<module>${path}</module>`).join("")}</modules>`;

async function inventory(
  files: Record<string, string>,
  options: { external?: boolean; excludePaths?: string[]; strict?: true } = {},
) {
  await using tmp = await scopedTemporaryDirectory("maven-project-");
  for (const [path, text] of Object.entries(files)) {
    await mkdir(dirname(join(tmp.path, path)), { recursive: true });
    await writeFile(join(tmp.path, path), text);
  }
  const warnings: string[] = [];
  const { strict, excludePaths = [], ...rest } = options;
  const packages = await installedPackages({
    repository: tmp.path,
    signal: new AbortController().signal,
    excludePaths,
    ...rest,
    ...(!strict && { warn: (message) => void warnings.push(message) }),
  });
  const declarations = packages.map(
    ({ name, version, lockfiles }) =>
      [`${name}@${version}`, lockfiles?.toSorted()] as const,
  );
  return {
    pins: declarations.map(([release]) => release).sort(),
    declarations,
    packages,
    warnings,
  };
}

test("reads exact versions from a project's own pom.xml", async () => {
  const { packages, warnings } = await inventory({
    "pom.xml": pom(
      "app",
      "<properties><codec.version>${major}.4</codec.version><major>2</major></properties>" +
        managed(
          dependency("managed", "3.1"),
          dependency("unused", "9.9"),
          dependency("typed", "7.0"),
          dependency("typed", "8.0", "<type>test-jar</type>"),
        ) +
        dependencies(
          dependency("literal", "1.2.3"),
          dependency("codec", "${codec.version}"),
          dependency("managed"),
          dependency("pinned", "[1.5]"),
          dependency("typed", "", "<type>test-jar</type>"),
        ),
    ),
  });
  expect(packages).toEqual(
    [
      ["literal", "1.2.3"],
      ["codec", "2.4"],
      ["managed", "3.1"],
      ["pinned", "1.5"],
      ["typed", "8.0"],
    ].map(([name, version]) => ({
      ecosystem: "Maven" as const,
      name: "org.example:" + name,
      version: version!,
      locations: [],
      lockfiles: ["pom.xml"],
    })),
  );
  expect(warnings).toEqual([]);
});

test("modules inherit versions from parents inside the checkout", async () => {
  const { pins, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      modules("api", "deep/web") +
        "<properties><codec.version>1.0</codec.version></properties>" +
        managed(
          dependency("codec", "${codec.version}"),
          dependency("data", "4.0"),
        ),
    ),
    "api/pom.xml": `<project>${parent()}<artifactId>api</artifactId><properties><codec.version>1.1</codec.version></properties>${dependencies(dependency("codec"), dependency("data", "4.2"))}</project>`,
    "deep/web/pom.xml": `<project>${parent("../..")}<artifactId>web</artifactId>${dependencies(
      dependency("codec"),
      dependency("data"),
      "<dependency><groupId>${project.groupId}</groupId><artifactId>api</artifactId><version>${project.version}</version></dependency>",
    )}</project>`,
  });
  // The api module overrides both its parent's property and managed version.
  // The dependency on api itself is source in this checkout, not a release.
  expect(pins).toEqual([
    "org.example:codec@1.0",
    "org.example:codec@1.1",
    "org.example:data@4.0",
    "org.example:data@4.2",
  ]);
  expect(warnings).toEqual([]);
});

test("resolves every spelling of a project's coordinates", async () => {
  const own = pom("codec", "").replace("com.acme", "org.example");
  const { pins, warnings } = await inventory({
    "pom.xml": pom("root", "<packaging>pom</packaging>").replace("1.0", "2.0"),
    "codec/pom.xml": own.replace(
      "</project>",
      parent(undefined, "2.0") +
        dependencies(
          dependency("version", "${version}"),
          dependency("parent-version", "${parent.version}"),
          dependency("${artifactId}-api", "3.0"),
          dependency("${project.parent.artifactId}-api", "4.0"),
          "<dependency><groupId>${groupId}</groupId><artifactId>group</artifactId><version>5.0</version></dependency>",
        ) +
        "</project>",
    ),
    // A property named version overrides the form without a prefix.
    "other/pom.xml": pom(
      "other",
      "<properties><version>6.0</version></properties>" +
        dependencies(
          dependency("property", "${version}"),
          dependency("project", "${project.version}"),
        ),
    ),
  });
  expect(pins).toEqual([
    "org.example:codec-api@3.0",
    "org.example:group@5.0",
    "org.example:parent-version@2.0",
    "org.example:project@1.0",
    "org.example:property@6.0",
    "org.example:root-api@4.0",
    "org.example:version@1.0",
  ]);
  expect(warnings).toEqual([]);
});

test("does not guess bare coordinates when a parent POM is missing", async () => {
  const { pins, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      parent("").replace("root", "remote") +
        "<packaging>pom</packaging>" +
        "<properties><parent.version>3.0</parent.version></properties>",
    ),
    "api/pom.xml": pom(
      "api",
      parent() +
        dependencies(
          dependency("unknown", "${version}"),
          dependency("inherited", "${parent.version}"),
          dependency("project", "${project.version}"),
          dependency("${pom.parent.artifactId}-api", "${pom.parent.version}"),
        ),
    ),
  });
  expect(pins).toEqual([
    "org.example:inherited@3.0",
    "org.example:project@1.0",
    "org.example:root-api@1.0",
  ]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("org.example:unknown");
});

test("does not substitute a bare coordinate that a profile may override", async () => {
  const { pins, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      "<packaging>pom</packaging><profiles><profile><id>default</id>" +
        "<activation><activeByDefault>true</activeByDefault></activation>" +
        "<properties><version>6.0</version></properties></profile></profiles>",
    ),
    "api/pom.xml": pom(
      "api",
      parent() +
        dependencies(
          dependency("unknown", "${version}"),
          dependency("${artifactId}-helper", "${project.version}"),
        ),
    ),
  });
  expect(pins).toEqual(["org.example:api-helper@1.0"]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("org.example:unknown");
});

test("resolves inherited dependencies in each child's context", async () => {
  const { declarations, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      "<packaging>pom</packaging><properties><v>1.0</v></properties>" +
        managed(dependency("data", "3.0")) +
        dependencies(
          dependency("codec", "${v}"),
          dependency("codec", "5.0", "<classifier>tests</classifier>"),
          dependency("data"),
        ),
    ),
    "api/pom.xml": pom(
      "api",
      parent() +
        "<properties><v>2.0</v></properties>" +
        managed(dependency("data", "4.0")) +
        dependencies(
          dependency("codec", "6.0", "<classifier>tests</classifier>"),
        ),
    ),
  });
  expect(declarations.sort()).toEqual([
    ["org.example:codec@1.0", ["pom.xml"]],
    ["org.example:codec@2.0", ["api/pom.xml"]],
    ["org.example:codec@5.0", ["pom.xml"]],
    ["org.example:codec@6.0", ["api/pom.xml"]],
    ["org.example:data@3.0", ["pom.xml"]],
    ["org.example:data@4.0", ["api/pom.xml"]],
  ]);
  expect(warnings).toEqual([]);
});

test("a redeclared dependency gets its missing version from management", async () => {
  const { declarations, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      "<packaging>pom</packaging>" + dependencies(dependency("codec", "1.0")),
    ),
    "api/pom.xml": pom(
      "api",
      parent() +
        managed(dependency("codec", "2.0")) +
        dependencies(dependency("codec", "3.0"), dependency("codec")),
    ),
    "web/pom.xml": pom("web", parent() + dependencies(dependency("codec"))),
  });
  expect(declarations.sort()).toEqual([
    ["org.example:codec@1.0", ["pom.xml"]],
    ["org.example:codec@2.0", ["api/pom.xml"]],
  ]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("org.example:codec");
});

const bomImport = (artifact: string, version = "1.0") =>
  `<dependency><groupId>com.acme</groupId><artifactId>${artifact}</artifactId><version>${version}</version><type>pom</type><scope>import</scope></dependency>`;

test("reads managed versions from BOMs in the same build", async () => {
  const { declarations, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      modules("bom", "nested", "app") +
        "<properties><revision>1.0</revision><v>9.0</v></properties>" +
        managed(
          bomImport("bom", "${revision}"),
          bomImport("nested"),
          dependency("own", "1.1"),
        ),
    ),
    // A BOM uses its own properties, not those of the POM that imports it.
    "bom/pom.xml": pom(
      "bom",
      "<packaging>pom</packaging>" +
        "<properties><revision>1.0</revision><v>2.0</v></properties>" +
        managed(
          bomImport("nested"),
          dependency("own", "7.0"),
          dependency("codec", "${v}"),
          dependency("typed", "3.0", "<type>test-jar</type>"),
        ),
    ).replace("<version>1.0</version>", "<version>${revision}</version>"),
    "nested/pom.xml": pom(
      "nested",
      "<packaging>pom</packaging>" +
        managed(dependency("codec", "7.0"), dependency("data", "4.0")),
    ),
    "app/pom.xml": pom(
      "app",
      parent() +
        dependencies(
          dependency("own"),
          dependency("codec"),
          dependency("data"),
          dependency("typed"),
          dependency("typed", "", "<type>test-jar</type>"),
        ),
    ),
  });
  expect(declarations.sort()).toEqual([
    ["org.example:codec@2.0", ["app/pom.xml"]],
    ["org.example:data@4.0", ["app/pom.xml"]],
    ["org.example:own@1.1", ["app/pom.xml"]],
    ["org.example:typed@3.0", ["app/pom.xml"]],
  ]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("org.example:typed");
});

const localBom = pom(
  "bom",
  "<packaging>pom</packaging>" + managed(dependency("codec", "2.0")),
);
const consumer = (imports: string, extra = "") =>
  pom("app", extra + managed(imports) + dependencies(dependency("codec")));

test.each<[string, string, Record<string, string>]>([
  [
    "an earlier remote BOM",
    consumer(bomImport("remote") + bomImport("bom")),
    { "bom/pom.xml": localBom },
  ],
  [
    "a remote parent",
    consumer(bomImport("bom"), parent("").replace("root", "remote")),
    { "bom/pom.xml": localBom },
  ],
  [
    "a remote BOM inside an earlier local BOM",
    consumer(bomImport("outer") + bomImport("bom")),
    {
      "bom/pom.xml": localBom,
      "outer/pom.xml": pom(
        "outer",
        "<packaging>pom</packaging>" + managed(bomImport("remote")),
      ),
    },
  ],
  [
    "another BOM version",
    consumer(bomImport("bom", "0.9")),
    { "bom/pom.xml": localBom },
  ],
  [
    "a cycle of BOMs",
    consumer(bomImport("outer")),
    {
      "outer/pom.xml": pom(
        "outer",
        "<packaging>pom</packaging>" + managed(bomImport("outer")),
      ),
    },
  ],
])("does not guess a managed version past %s", async (_, app, boms) => {
  const { pins, warnings } = await inventory({
    "pom.xml": pom("root", modules("app", "bom", "outer")),
    "app/pom.xml": app,
    "bom/pom.xml": pom("unused", "<packaging>pom</packaging>"),
    "outer/pom.xml": pom("unused-outer", "<packaging>pom</packaging>"),
    ...boms,
  });
  expect(pins).toEqual([]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("org.example:codec");
});

test("a later remote BOM cannot replace a version from a local BOM", async () => {
  const { pins, warnings } = await inventory({
    "pom.xml": pom("root", modules("app", "bom")),
    "app/pom.xml": consumer(bomImport("bom") + bomImport("remote")),
    "bom/pom.xml": localBom,
  });
  expect(pins).toEqual(["org.example:codec@2.0"]);
  expect(warnings).toEqual([]);
});

test("does not import a BOM from an independent build", async () => {
  const { pins, warnings } = await inventory({
    "app/pom.xml": consumer(bomImport("bom")),
    "bom/pom.xml": localBom,
  });
  expect(pins).toEqual([]);
  expect(warnings[0]).toContain("org.example:codec");
});

test("only skips primary artifacts in the same explicit Maven build", async () => {
  const library = (artifact: string, body = "") =>
    pom(artifact, body).replace("com.acme", "org.example");
  const { declarations, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      "<properties><apps>nested</apps></properties>" +
        modules("lib", "pom-only", "plugin", "${apps}", "shared"),
    ),
    "lib/pom.xml": library("lib"),
    "pom-only/pom.xml": library("pom-only", "<packaging>pom</packaging>"),
    "plugin/pom.xml": library("plugin", "<packaging>maven-plugin</packaging>"),
    "nested/pom.xml": pom("nested", modules("local", "external")),
    "nested/local/pom.xml": pom(
      "local",
      dependencies(
        dependency("lib", "1.0"),
        dependency("lib", "1.0", "<type>pom</type>"),
        dependency("pom-only", "1.0", "<type>pom</type>"),
        dependency("plugin", "1.0"),
      ),
    ),
    "nested/external/pom.xml": pom(
      "external",
      dependencies(
        dependency("lib", "1.0", "<classifier>linux</classifier>"),
        dependency("pom-only", "1.0"),
        dependency("plugin", "1.0", "<type>test-jar</type>"),
      ),
    ),
    "standalone/pom.xml": pom(
      "standalone",
      dependencies(dependency("lib", "1.0")),
    ),
    // The second build also includes this consumer, but does not supply lib.
    "other/pom.xml": pom("other", modules("../shared")),
    "shared/pom.xml": pom("shared", dependencies(dependency("lib", "1.0"))),
  });
  expect(declarations).toEqual([
    [
      "org.example:lib@1.0",
      ["nested/external/pom.xml", "shared/pom.xml", "standalone/pom.xml"],
    ],
    ["org.example:pom-only@1.0", ["nested/external/pom.xml"]],
    ["org.example:plugin@1.0", ["nested/external/pom.xml"]],
  ]);
  expect(warnings).toEqual([]);
});

test("a local Maven module masks only its own version and never masks system JARs", async () => {
  const system = dependency(
    "lib",
    "2.0",
    "<scope>system</scope><systemPath>/opt/lib.jar</systemPath>",
  );
  const { declarations, warnings } = await inventory({
    "pom.xml": pom("root", modules("lib", "direct", "managed", "old", "same")),
    "lib/pom.xml":
      "<project><groupId>org.example</groupId><artifactId>lib</artifactId><version>2.0</version></project>",
    "old/pom.xml": pom(
      "old",
      managed(dependency("lib", "1.0")) + dependencies(dependency("lib")),
    ),
    "same/pom.xml": pom("same", dependencies(dependency("lib", "[2.0]"))),
    "direct/pom.xml": pom("direct", dependencies(system)),
    "managed/pom.xml": pom(
      "managed",
      managed(system) + dependencies(dependency("lib")),
    ),
  });
  expect(declarations.sort()).toEqual([
    ["org.example:lib@1.0", ["old/pom.xml"]],
    ["org.example:lib@2.0", ["direct/pom.xml", "managed/pom.xml"]],
  ]);
  expect(warnings).toEqual([]);
});

test("resolves local parent ranges and reports unmatched or unsupported ones", async () => {
  const child = (name: string, range: string, version: string) =>
    pom(
      name,
      parent(undefined, range) + `<properties><v>${version}</v></properties>`,
    );
  const { declarations, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      "<packaging>pom</packaging><properties><v>2.0</v></properties>" +
        dependencies(dependency("codec", "${v}")),
    ),
    "fixed/pom.xml": child("fixed", "[1.0]", "1.1"),
    "from/pom.xml": child("from", "[1.0,2.0)", "1.2"),
    "up-to/pom.xml": child("up-to", "(, 1.0]", "1.3"),
    "excluded/pom.xml": child("excluded", "(1.0,2.0)", "9.1"),
    "unsupported/pom.xml": child("unsupported", "(,0.9],[1.0,2.0)", "9.2"),
    // Maven interpolates the declared requirement into the dependency version.
    "declared/pom.xml": pom(
      "declared",
      parent(undefined, "[1.0, 2.0)") +
        dependencies(dependency("parent-version", "${project.parent.version}")),
    ),
  });
  expect(declarations.sort()).toEqual([
    ["org.example:codec@1.1", ["fixed/pom.xml"]],
    ["org.example:codec@1.2", ["from/pom.xml"]],
    ["org.example:codec@1.3", ["up-to/pom.xml"]],
    ["org.example:codec@2.0", ["declared/pom.xml", "pom.xml"]],
  ]);
  expect(warnings).toHaveLength(2);
  expect(warnings[0]).toContain("org.example:parent-version");
  expect(warnings[1]).toContain("com.acme:root@(1.0,2.0)");
  expect(warnings[1]).toContain("com.acme:root@(,0.9],[1.0,2.0)");
});

test("expands deep property chains without exhausting the call stack", async () => {
  const chain = Array.from(
    { length: 12_000 },
    (_, i) => `<v${i}>${i === 11_999 ? "1.2" : `\${v${i + 1}}`}</v${i}>`,
  ).join("");
  const { pins, warnings } = await inventory({
    "pom.xml": pom(
      "app",
      `<properties>${chain}</properties>` +
        dependencies(
          dependency("codec", "${v0}"),
          dependency("other", "${v1}.3"),
        ),
    ),
  });
  expect(pins).toEqual(["org.example:codec@1.2", "org.example:other@1.2.3"]);
  expect(warnings).toEqual([]);
});

test("warns once about versions that the checkout does not determine", async () => {
  const bom = dependency("bom", "1.0", "<type>pom</type><scope>import</scope>");
  const files = {
    "pom.xml": pom(
      "root",
      "<properties><a>${b}</a><b>${a}</b></properties>" +
        managed(bom, dependency("codec", "6.0")) +
        dependencies(
          dependency("from-bom"),
          dependency("cycle", "${a}"),
          dependency("range", "[1.0,2.0)"),
          dependency("latest", "LATEST"),
          dependency("known", "5.0"),
        ),
    ),
    // The root is not the parent these modules name.
    "other/pom.xml": `<project>${parent(undefined, "2.0")}<artifactId>other</artifactId>${dependencies(dependency("codec"))}</project>`,
    "fork/pom.xml": `<project>${parent().replace("com.acme", "com.other")}<artifactId>fork</artifactId>${dependencies(dependency("codec"))}</project>`,
    "remote/pom.xml": `<project>${parent("")}<artifactId>remote</artifactId>${dependencies(dependency("codec"))}</project>`,
  };
  const { pins, warnings } = await inventory(files);
  expect(pins).toEqual(["org.example:known@5.0"]);
  expect(warnings).toEqual([
    "Could not determine the version of 5 Maven dependencies from pom.xml files in the checkout: org.example:codec, org.example:cycle, org.example:from-bom. Known advisories for them were not checked.",
  ]);
  // Strict mode allows these, as it does a checkout with no known versions.
  expect((await inventory(files, { strict: true })).pins).toEqual(pins);
});

test("keeps vendored, external and excluded POMs out of project dependencies", async () => {
  const project = pom("app", dependencies(dependency("codec", "1.0")));
  const files = {
    "excluded/pom.xml": project,
    "node_modules/tool/pom.xml": project,
    "vendor/app/pom.xml": project,
  };
  expect(
    (await inventory(files, { excludePaths: ["excluded"] })).packages,
  ).toEqual([
    {
      ecosystem: "Maven",
      name: "com.acme:app",
      version: "1.0",
      locations: ["vendor/app/pom.xml"],
    },
  ]);
  // External directories supply source, never additional versions.
  expect(
    (await inventory({ "pom.xml": project }, { external: true })).pins,
  ).toEqual([]);
});

test("a malformed pom.xml does not hide its siblings", async () => {
  const files = {
    "broken/pom.xml": "<project><dependencies>",
    "pom.xml": pom("app", dependencies(dependency("codec", "1.0"))),
  };
  const { pins, warnings } = await inventory(files);
  expect(pins).toEqual(["org.example:codec@1.0"]);
  expect(warnings).toEqual([
    "Could not parse 1 dependency lockfile: broken/pom.xml.",
  ]);
});

test("bounds Maven substitutions without losing sibling dependencies", () => {
  const half = "1".repeat(128);
  const root = pom(
    "root",
    `<properties><p>${half}</p><pair>\${p}\${p}</pair><long>\${pair}\${p}</long></properties>` +
      dependencies(
        dependency("prefix", half + half + "${p}"),
        dependency("amplified", "${pair}".repeat(8)),
        dependency("nested", "${long}"),
        dependency("exact", "${pair}"),
        dependency("middle", "${p}.${p}"),
        dependency("suffix", "${pair}0"),
      ),
  );
  const { packages, unresolved } = projectDependencies(
    new Map([["pom.xml", parseProject("pom.xml", root)]]),
  );
  expect(unresolved).toEqual(
    ["amplified", "middle", "nested", "prefix", "suffix"].map(
      (name) => "org.example:" + name,
    ),
  );
  expect(packages.get("pom.xml")).toEqual([
    { ecosystem: "Maven", name: "org.example:exact", version: half + half },
  ]);
});

test("long literal and interpolated module paths keep reactor dependencies local", () => {
  const segment = "nested/".repeat(24);
  const prefix = segment + segment;
  const deepRoot = "sub/".repeat(16) + "pom.xml";
  const up = "../".repeat(16);
  const lib = parseProject(
    prefix + "lib/pom.xml",
    "<project><groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></project>",
  );
  for (const [rootPath, path] of [
    ["pom.xml", prefix + "lib"],
    ["pom.xml", prefix + "${module}"],
    ["pom.xml", "${segment}${segment}${module}"],
    ["pom.xml", "${fullPath}"],
    ["pom.xml", "${file}"],
    ["a/b/c/d/pom.xml", "${relative}"],
    [deepRoot, up + prefix + "lib"],
    [deepRoot, up + prefix + "${module}"],
    [deepRoot, "${first}${segment}${module}"],
    [deepRoot, "${deepPath}"],
    [deepRoot, "${deepFile}"],
    [deepRoot, "./${deepFile}"],
  ] as const) {
    const root = pom(
      "root",
      modules(path) +
        `<properties><segment>${segment}</segment><module>lib</module>` +
        `<first>${up}${segment}</first><deepPath>${up}${prefix}lib</deepPath>` +
        "<fullPath>${segment}${segment}${module}</fullPath>" +
        "<file>./${fullPath}/pom.xml</file>" +
        "<deepFile>./${deepPath}/pom.xml</deepFile>" +
        "<relative>../../../../${fullPath}</relative></properties>" +
        dependencies(dependency("lib", "1.0")),
    );
    const { packages, unresolved, unresolvedModules } = projectDependencies(
      new Map([
        [rootPath, parseProject(rootPath, root)],
        [lib.path, lib],
      ]),
    );
    expect(unresolved).toEqual([]);
    expect(unresolvedModules).toEqual([]);
    expect(packages.get(rootPath)).toEqual([]);
  }
});

test("warns about oversized, cyclic and unknown module paths and keeps valid siblings", async () => {
  const doubling = Array.from(
    { length: 40 },
    (_, i) => `<p${i + 1}>\${p${i}}\${p${i}}</p${i + 1}>`,
  ).join("");
  const { pins, warnings } = await inventory({
    "pom.xml": pom(
      "root",
      `<properties><p0>x</p0>${doubling}<a>\${b}</a><b>\${a}</b><library>lib</library></properties>` +
        modules("${p40}", "${a}", "${missing}", "${library}", "app"),
    ),
    "lib/pom.xml": pom("lib", "").replace("com.acme", "org.example"),
    "app/pom.xml": pom(
      "app",
      dependencies(dependency("lib", "1.0"), dependency("external", "2.0")),
    ),
  });
  expect(pins).toEqual(["org.example:external@2.0"]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("3 Maven module paths");
  for (const path of ["${p40}", "${a}", "${missing}"])
    expect(warnings[0]).toContain("pom.xml: " + path);
});

test("reports a missing module POM without guessing from matching coordinates elsewhere", async () => {
  const { pins, warnings } = await inventory({
    "build/pom.xml": pom("root", modules("lib", "app")),
    "build/app/pom.xml": pom("app", dependencies(dependency("lib", "1.0"))),
    "other/lib/pom.xml": pom("lib", "").replace("com.acme", "org.example"),
  });
  expect(pins).toEqual(["org.example:lib@1.0"]);
  expect(warnings).toHaveLength(1);
  expect(warnings[0]).toContain("build/pom.xml: lib");
});
