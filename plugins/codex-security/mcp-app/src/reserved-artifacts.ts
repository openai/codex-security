const reservedPaths = [
  "artifacts/01_context/false_positive_feedback.json",
  "artifacts/02_discovery/candidate_ledger.jsonl",
  "artifacts/02_discovery/in_scope_files.txt",
  "artifacts/deep_discovery",
];

export function isReservedArtifactPath(lowercasePath: string) {
  return reservedPaths.some(
    (reserved) =>
      lowercasePath === reserved || lowercasePath.startsWith(reserved + "/"),
  );
}
