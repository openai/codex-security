export const snapshotServer = "cs_source";
export const tokenVariable = "CODEX_SECURITY_SNAPSHOT_TOKEN";
export interface SnapshotEndpoint {
  workspace: string;
  url: string;
  token: string;
}
export const snapshotTools = [
  "read_source",
  "list_source",
  "search_source",
] as const;
// Also budget path and cursor bytes, including JSON escaping.
export const McpPageBytes = 8 * 1024;
