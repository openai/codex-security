import { fileURLToPath } from "node:url";
import { nodeCommand } from "./shell.js";

export function fileStatusCommand(home: string) {
  const script = new URL("../fixtures/file-login-status.mjs", import.meta.url);
  return { ...nodeCommand(), args: [fileURLToPath(script), home] };
}

// Syntactically valid ID-token claims for the pinned native login status command.
export const chatGptTokens = {
  id_token: "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0In0.c2ln",
  access_token: "synthetic-access",
  refresh_token: "synthetic-refresh",
};
