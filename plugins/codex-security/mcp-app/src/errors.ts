export class CodexSecurityError extends Error {}
export class InvalidTargetError extends CodexSecurityError {}

export function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}
