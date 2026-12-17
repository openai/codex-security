import { importSource } from "../import-module.ts";

export const {
  addStoppedReview,
  captureSavedResults,
  recoverUnsealedCoverage,
} = await importSource("src/workbench/retained-coverage.ts");

export async function mergeSavedResults(
  ...args: Parameters<typeof captureSavedResults>
) {
  const captured = await captureSavedResults(...args);
  await captured.publishCheckpoint();
  return captured.documents;
}
