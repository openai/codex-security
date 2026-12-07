import { test } from "node:test";
import {
  embeddingUpgrade,
  pythonMigrations,
} from "./workbench-upgrade-fixture.ts";

test("Python migrations separate cached local vectors from legacy service vectors", () => {
  pythonMigrations([":memory:"], embeddingUpgrade);
});
