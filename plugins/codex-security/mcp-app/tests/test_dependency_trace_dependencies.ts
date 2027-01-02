import assert from "node:assert/strict";
import test from "node:test";
import {
  dependencyEvidence,
  isDependencyManifest,
} from "../src/dependency-trace/dependencies.ts";

function npmFacts(contents: string, name = "codec") {
  return dependencyEvidence(contents, "package.json", name);
}

test("direct npm dependency maps yield a citation in the consuming manifest", () => {
  const source = "apps/viewer/package.json";
  const name = "@example/codec";
  for (const key of [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
  ]) {
    const manifest = { scripts: { [name]: "test" }, [key]: { [name]: "^1" } };
    assert.deepEqual(
      dependencyEvidence(JSON.stringify(manifest, null, 2), source, name),
      [
        {
          source,
          line: 6,
          step: {
            from: { kind: "file", name: source },
            relation: "depends_on",
            to: { kind: "package", name, scope: source },
          },
        },
      ],
    );
  }
});

test("compact manifests identify packages by key and deduplicate across dependency maps", () => {
  const json =
    '{"devDependencies":{"codec":"^1"},"dependencies":{"codec":"2","other":"1"}}';
  for (const name of ["codec", "other"]) {
    const facts = npmFacts(json, name);
    assert.deepEqual(npmFacts("\uFEFF" + json, name), facts);
    assert.deepEqual(
      facts.map((fact) => [fact.line, fact.step.to?.name, fact.step.to?.scope]),
      [[1, name, "package.json"]],
    );
  }
});

test("line citations follow effective JSON keys, including escaped and duplicate names", () => {
  const contents = [
    '{"dependencies":{"codec":"1"},',
    '"description":"examples like {\\"codec\\":null}",',
    '"dependencies":{"codec":"2",',
    '"\\u0063odec":',
    '"^3"},',
    '"nested":[{"codec":"example"}]}',
  ].join("\n");
  const facts = npmFacts(contents);
  assert.equal(facts[0]?.line, 4);
  assert.deepEqual(npmFacts("\uFEFF" + contents), facts);
});

test("workspace ranges keep the declared package name", () => {
  for (const name of ["codec", "@example/codec"]) {
    for (const range of [
      "",
      "*",
      "X",
      "1.x",
      "1.2.3-rc.0",
      "x.x",
      "^",
      "~",
      "^1.2.0-beta.1",
      ">=1 <3",
      " ^1.2.0",
      "v1.2.3",
      `${name}@`,
      `${name}@*`,
      `${name}@x`,
      `${name}@^1.2.0`,
      `${name}@ *`,
      `${name}@v1.2.3`,
    ]) {
      const request = `workspace:${range}`;
      const facts = npmFacts(
        `{"dependencies":{\n"${name}":"${request}"}}`,
        name,
      );
      assert.deepEqual(
        facts.map(({ line, step }) => [line, step.to?.name]),
        [[2, name]],
        `${name}: ${request}`,
      );
    }
  }
});

test("pnpm catalog lookups resolve YAML aliases, trimmed names, and workspace ranges", () => {
  const workspace = [
    "catalog:",
    "  base: &shared ^1.2.0",
    "  codec: *shared",
    "catalogs:",
    "  template: &group",
    "    codec: *shared",
    '    "@example/codec": "workspace:@example/codec@^1.2.0"',
    "  mirror: *group",
  ].join("\n");
  for (const [name, request] of [
    ["codec", "catalog:"],
    ["codec", "catalog: default"],
    ["codec", "catalog: mirror"],
    ["@example/codec", "catalog:mirror"],
    ["@example/codec", "catalog: mirror"],
  ] as const) {
    const facts = dependencyEvidence(
      `{"dependencies":{\n"${name}":"${request}"}}`,
      "package.json",
      name,
      () => workspace,
    );
    assert.deepEqual(
      facts.map(({ line, step }) => [line, step.to?.name]),
      [[2, name]],
      `${name}: ${request}`,
    );
  }

  for (const invalidWorkspace of [
    "catalog:\n  codec: ^1.0.0\ncatalogs:\n  default:\n    codec: ^1.0.0\n",
    "catalog:\n  codec: *missing\n",
    "catalog:\n  codec: *later\n  later: &later ^1.0.0\n",
    "catalog:\n  other: &alias npm:other@1.0.0\n  codec: *alias\n",
    "catalog:\n  other: &ws workspace:other@*\n  codec: *ws\n",
  ]) {
    assert.deepEqual(
      dependencyEvidence(
        '{"dependencies":{"codec":"catalog:"}}',
        "package.json",
        "codec",
        () => invalidWorkspace,
      ),
      [],
      invalidWorkspace,
    );
  }
});

test("npm evidence requires a direct dependency key and a strict manifest", () => {
  for (const contents of [
    '{"name":"codec","description":"depends on codec","scripts":{"codec":"codec"}}',
    '{"packages":{"":{"dependencies":{"codec":"1"}}}}',
    '{"overrides":{"codec":"1"},"dependencies":{"other":"npm:codec@^2","codec-extra":"3"}}',
    '{"dependencies":{"codec":"npm:other@1"}}',
    '{"dependencies":{"codec":"file:../other"}}',
    '{"dependencies":{"codec":"other.tgz"}}',
    '{"dependencies":{"codec":"workspace:other@*"}}',
    '{"dependencies":{"codec":"workspace: codec@*"}}',
    '{"dependencies":{"codec":"workspace:codec@../other"}}',
    '{"dependencies":{"codec":"workspace:3d-codec@^1"}}',
    '{"dependencies":{"codec":"workspace:3d-codec"}}',
    '{"dependencies":{"codec":"workspace:v8-codec"}}',
    '{"dependencies":{"codec":"workspace:v8.js"}}',
    '{"dependencies":{"codec":"workspace:x.other"}}',
    '{"dependencies":{"codec":"workspace:1.x.foo"}}',
    '{"dependencies":{"codec":"workspace:../other"}}',
    '{"dependencies":{"codec":{"version":"1"}}}',
    '{"dependencies":{"codec":"1"},}',
    '\uFEFF{"dependencies":{"codec":"1"},}',
    ' \uFEFF{"dependencies":{"codec":"1"}}',
    '\uFEFF\uFEFF{"dependencies":{"codec":"1"}}',
    '{"dependencies":{"codec":"1"},"dependencies":{}}',
    "null",
  ]) {
    assert.deepEqual(npmFacts(contents), [], contents);
  }
  assert.deepEqual(npmFacts('{"dependencies":{}}', "constructor"), []);
  for (const file of ["package-lock.json", "README.md", "Dockerfile.txt"]) {
    assert.equal(isDependencyManifest(file), false);
    assert.deepEqual(
      dependencyEvidence('{"dependencies":{"codec":"1"}}', file, "codec"),
      [],
    );
  }
});

function installLines(recipe: string, name = "ffmpeg") {
  return dependencyEvidence(recipe, "Dockerfile", name).map(({ line }) => line);
}

test("a build cites the first install of a package in each stage and consuming file", () => {
  const recipe = [
    "# syntax = docker/dockerfile:1.7",
    "FROM --platform=$BUILDPLATFORM debian:stable AS build",
    "RUN apt-get -y install xz-utils g++ libstdc++6 ffmpeg",
    "RUN apt-get install -y ffmpeg",
    'from  --platform="linux/arm64/v8"  alpine',
    "RUN apk --no-cache add R libstdc++ ffmpeg",
    "FrOm\tregistry.example:5000/team/debian:stable\tAs\tpackage",
    "RUN apt-get install ffmpeg",
    "FROM scratch AS final",
    "COPY --from=build /work/output /app",
    "COPY <<EOF /example",
    "RUN apt-get install ffmpeg",
    "EOF",
  ].join("\n");
  for (const file of ["apps/video/Dockerfile", "tools/Containerfile"]) {
    assert.deepEqual(
      dependencyEvidence(recipe, file, "ffmpeg"),
      [
        [3, "stage build", `${file}#FROM line 2`],
        [6, "stage at line 5", `${file}#FROM line 5`],
        [8, "stage package", `${file}#FROM line 7`],
      ].map(([line, name, scope]) => ({
        source: file,
        line,
        step: {
          from: { kind: "build", name, scope },
          relation: "depends_on",
          to: { kind: "package", name: "ffmpeg", scope },
        },
      })),
    );
  }
  assert.deepEqual(installLines(recipe, "g++"), [3]);
  assert.deepEqual(installLines(recipe, "libstdc++6"), [3]);
  assert.deepEqual(installLines(recipe, "libstdc++"), [6]);
  assert.deepEqual(installLines(recipe, "R"), [6]);
  assert.deepEqual(installLines(recipe, "r"), []);
});

test("leading install options and version pins keep the package name and RUN citation", () => {
  for (const command of [
    "apt-get install --yes ffmpeg",
    "apt-get install -y --no-install-recommends ffmpeg",
    "apt-get install --no-install-recommends --assume-yes ffmpeg=7:5.1.6-0+deb12u1",
    "apt-get install -y curl=7.88.1-10 ffmpeg",
    "apt-get install ffmpeg=7:5.1.*",
    "apk add --no-cache ffmpeg=6.1.1-r0",
    "apt-get --yes --no-install-recommends install ffmpeg",
    "apt-get --assume-yes install --no-install-recommends curl ffmpeg=7:5.1.*",
  ]) {
    assert.deepEqual(installLines(`FROM base\nRUN ${command}`), [2], command);
  }
});

test("a digest-pinned dockerfile:1 syntax directive keeps the recipe", () => {
  const digest = `sha256:${"a".repeat(64)}`;
  for (const [syntax, lines] of [
    [`docker/dockerfile:1@${digest}`, [3]],
    [`docker/dockerfile:1.7@${digest}`, [3]],
    ["docker/dockerfile:1@sha256:abc", []],
    [`example/frontend@${digest}`, []],
  ] as const) {
    const recipe = `# syntax=${syntax}\nFROM debian\nRUN apt-get install --yes --no-install-recommends ffmpeg=7:5.1.*`;
    assert.deepEqual(installLines(recipe), lines, syntax);
  }
});

test("only complete literal RUN instructions in a known stage yield build facts", () => {
  for (const directive of [
    "# RUN apt-get install ffmpeg",
    "CMD apt-get install ffmpeg",
    "ONBUILD RUN apt-get install ffmpeg",
    'LABEL example="RUN apt-get install ffmpeg"',
    "RUN echo apt-get install ffmpeg",
    "RUN sh -c 'apt-get install ffmpeg'",
    'RUN ["echo","apt-get install ffmpeg"]',
    "RUN if true; then apt-get install ffmpeg; fi",
    "RUN apt-get install ffmpeg && echo done",
    "RUN apt-get install ffmpeg | cat",
    "RUN apt-get install ffmpeg # optional",
    "RUN apt-get install -s ffmpeg",
    "RUN apt-get install --yes -t bookworm ffmpeg",
    "RUN apt-get install -o Debug::pkgProblemResolver=yes ffmpeg",
    "RUN apt-get install ffmpeg --no-install-recommends",
    "RUN apt-get install --no-cache ffmpeg",
    "RUN apk add --yes ffmpeg",
    "RUN apt-get -y -s install ffmpeg",
    "RUN apt-get -t bookworm install ffmpeg",
    "RUN apt-get --no-cache install ffmpeg",
    "RUN apt-get -y remove ffmpeg",
    "RUN apt-get -y ffmpeg",
    "RUN apt-get -y",
    "RUN apt-get -y install ffmpeg --yes",
    "RUN apk --yes add ffmpeg",
    "RUN apk --no-cache --simulate add ffmpeg",
    "RUN apk --no-cache del ffmpeg",
    "RUN apt-get install ffmpeg=",
    "RUN apt-get install ffmpeg=$V",
    "RUN apt-get install ffmpeg=1=2",
    "RUN apt-get install ffmpeg=1-",
    "RUN apt-get install ffmpeg curl=$VERSION",
    "RUN apt-get install ffmpeg-tools=1.2",
    "RUN apt-get install R ffmpeg",
    "RUN apt-get install ffmpeg-",
    "RUN apt-get install ffmpeg-tools",
    "RUN apk add $PKG ffmpeg",
    "RUN apk add --virtual ffmpeg",
    "COPY <<EOF /example\nRUN apt-get install ffmpeg\nEOF",
    "RUN cat <<'EOF'\nRUN apt-get install ffmpeg\nEOF",
    "LABEL example=\\\nRUN apt-get install ffmpeg",
    'SHELL ["/bin/echo"]\nRUN apt-get install ffmpeg',
    "FROM --platform=${TARGETPLATFORM} ${BASE}\nRUN apt-get install ffmpeg",
    "FROM --platform= debian\nRUN apt-get install ffmpeg",
    "FROM --platform linux/amd64 debian\nRUN apt-get install ffmpeg",
    "FROM --platform=linux/amd64\nRUN apt-get install ffmpeg",
    'FROM --platform="linux/amd64 debian\nRUN apt-get install ffmpeg',
    "FROM --platform=linux/amd64\\ debian\nRUN apt-get install ffmpeg",
    "FROM --PLATFORM=linux/amd64 debian\nRUN apt-get install ffmpeg",
    "FROM --unknown=1 debian\nRUN apt-get install ffmpeg",
    "FROM ${BASE}\nRUN apt-get install ffmpeg",
    "An example:\n```dockerfile\nFROM debian\nRUN apt-get install ffmpeg\n```",
  ]) {
    assert.deepEqual(installLines("FROM debian\n" + directive), [], directive);
  }
  assert.deepEqual(
    dependencyEvidence("RUN apt-get install ffmpeg", "Containerfile", "ffmpeg"),
    [],
  );
  assert.deepEqual(
    dependencyEvidence(
      "FROM debian\nRUN apt-get install ffmpeg",
      "notes.md",
      "ffmpeg",
    ),
    [],
  );
  assert.deepEqual(
    installLines(
      "# escape=`\nFROM windows\nLABEL x=`\nRUN apt-get install ffmpeg",
    ),
    [],
  );
});
