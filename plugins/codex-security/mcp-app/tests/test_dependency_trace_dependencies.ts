import assert from "node:assert/strict";
import test from "node:test";
import {
  dependencyEvidence,
  isDependencyManifest,
} from "../src/dependency-trace/dependencies.ts";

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
    const facts = dependencyEvidence(json, "package.json", name);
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
  const [fact] = dependencyEvidence(contents, "package.json", "codec");
  assert.equal(fact?.line, 4);
});

test("a leading UTF-8 BOM keeps the npm declaration and its line, and still requires valid JSON", () => {
  const json = '{\n  "dependencies": {\n    "codec": "1"\n  }\n}';
  const lines = (contents: string) =>
    dependencyEvidence(contents, "package.json", "codec").map(
      ({ line }) => line,
    );
  assert.deepEqual(lines(json), [3]);
  assert.deepEqual(lines("\uFEFF" + json), [3]);
  assert.deepEqual(lines('\uFEFF{"dependencies":{"codec":"1"}}'), [1]);
  for (const contents of ["\uFEFF" + json + ",", "\uFEFF\uFEFF" + json])
    assert.deepEqual(lines(contents), []);
});

test("npm evidence requires a direct dependency key and a strict manifest", () => {
  for (const contents of [
    '{"name":"codec","description":"depends on codec","scripts":{"codec":"codec"}}',
    '{"packages":{"":{"dependencies":{"codec":"1"}}}}',
    '{"overrides":{"codec":"1"},"dependencies":{"other":"npm:codec@^2","codec-extra":"3"}}',
    '{"dependencies":{"codec":"npm:other@1"}}',
    '{"dependencies":{"codec":"file:../other"}}',
    '{"dependencies":{"codec":"other.tgz"}}',
    '{"dependencies":{"codec":{"version":"1"}}}',
    '{"dependencies":{"codec":"1"},}',
    '{"dependencies":{"codec":"1"},"dependencies":{}}',
    "null",
  ]) {
    assert.deepEqual(
      dependencyEvidence(contents, "package.json", "codec"),
      [],
      contents,
    );
  }
  assert.deepEqual(
    dependencyEvidence('{"dependencies":{}}', "package.json", "constructor"),
    [],
  );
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

test("a build declares one package per explicit installing stage and consuming file", () => {
  const recipe = [
    "# syntax = docker/dockerfile:1.7",
    "FROM debian:stable AS build",
    "RUN apt-get install -y xz-utils g++ libstdc++6 ffmpeg",
    "RUN apt-get install ffmpeg",
    "FROM alpine",
    "RUN apk add --no-cache R libstdc++ ffmpeg",
    "FROM scratch AS final",
    "COPY --from=build /work/output /app",
    "COPY <<EOF /example",
    "RUN apt-get install ffmpeg",
    "EOF",
  ].join("\n");
  const files = ["apps/video/Dockerfile", "tools/Containerfile"];
  const copies = files.flatMap((file) =>
    dependencyEvidence(recipe, file, "ffmpeg"),
  );
  assert.deepEqual(
    copies,
    files.flatMap((file) =>
      [
        [3, "stage build", `${file}#FROM line 2`],
        [6, "stage at line 5", `${file}#FROM line 5`],
      ].map(([line, name, scope]) => ({
        source: file,
        line,
        step: {
          from: { kind: "build", name, scope },
          relation: "depends_on",
          to: { kind: "package", name: "ffmpeg", scope },
        },
      })),
    ),
  );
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
    "FROM ${BASE}\nRUN apt-get install ffmpeg",
    "An example:\n```dockerfile\nFROM debian\nRUN apt-get install ffmpeg\n```",
  ]) {
    assert.deepEqual(
      dependencyEvidence("FROM debian\n" + directive, "Dockerfile", "ffmpeg"),
      [],
      directive,
    );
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
    dependencyEvidence(
      "# escape=`\nFROM windows\nLABEL x=`\nRUN apt-get install ffmpeg",
      "Dockerfile",
      "ffmpeg",
    ),
    [],
  );
});
