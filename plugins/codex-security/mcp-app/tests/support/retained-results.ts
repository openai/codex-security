import { importSource } from "../import-module.ts";

const { captureSavedResults } = await importSource(
  "src/workbench/retained-coverage.ts",
);

export async function mergeSavedResults(...args: unknown[]) {
  const captured = await captureSavedResults(...args);
  await captured.publishCheckpoint();
  return captured.documents;
}
