export { parseUniqueJson } from '../../plugins/codex-security/mcp-app/src/json-keys.ts';

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function asRecord(value: unknown) {
  return isRecord(value) ? value : undefined;
}
