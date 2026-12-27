import { expect, test } from "bun:test";
import { parseProject, projectDependencies } from "../src/maven-project.js";

const dependency = (artifact: string, version: string) =>
  `<dependency><groupId>org.example</groupId><artifactId>${artifact}</artifactId><version>${version}</version></dependency>`;

function inventory(body: string, modules: Record<string, string> = {}) {
  const projects = new Map(
    Object.entries({ "pom.xml": body, ...modules }).map(([path, content]) => [
      path,
      parseProject(path, `<project>${content}</project>`),
    ]),
  );
  const { packages, unresolved } = projectDependencies(projects);
  return { pins: packages.get("pom.xml")!, unresolved };
}

test("leaves repeated Maven properties unresolved when their total is too long", () => {
  const { pins, unresolved } = inventory(
    `<properties><p>${"1".repeat(256)}</p></properties><dependencies>` +
      dependency("amplified", "${p}".repeat(8)) +
      dependency("sibling", "2.0") +
      "</dependencies>",
  );
  expect(unresolved).toEqual(["org.example:amplified"]);
  expect(pins).toEqual([
    { ecosystem: "Maven", name: "org.example:sibling", version: "2.0" },
  ]);
});

test("counts literal text and nested substitutions up to the exact boundary", () => {
  const half = "1".repeat(128);
  const { pins, unresolved } = inventory(
    `<properties><p>${half}</p><pair>\${p}\${p}</pair></properties><dependencies>` +
      dependency("exact", "${pair}") +
      dependency("middle", "${p}.${p}") +
      dependency("suffix", "${pair}0") +
      "</dependencies>",
  );
  expect(unresolved).toEqual(["org.example:middle", "org.example:suffix"]);
  expect(pins).toEqual([
    { ecosystem: "Maven", name: "org.example:exact", version: half + half },
  ]);
});

test("still recognizes local modules with long literal paths", () => {
  const path = "nested/".repeat(40) + "lib";
  const { pins, unresolved } = inventory(
    `<packaging>pom</packaging><modules><module>${path}</module></modules>` +
      `<dependencies>${dependency("lib", "1.0")}</dependencies>`,
    {
      [path + "/pom.xml"]:
        "<groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version>",
    },
  );
  expect(unresolved).toEqual([]);
  expect(pins).toEqual([]);
});
