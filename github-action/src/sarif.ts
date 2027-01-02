import { isRecord } from './json.ts';

export function safeSourcePath(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 &&
    !/[\\\x00-\x1f\x7f]/u.test(value) && !value.startsWith('/') &&
    !/^(?:[a-z]:|[a-z][a-z0-9+.-]*:\/\/)/iu.test(value) &&
    value.split('/').every((part) => part !== '..');
}

// For valid JSON each colon outside a string corresponds to one object member.
// JSON.parse collapses duplicate keys, so the parsed tree would have fewer.
function memberCount(source: string): number {
  let count = 0;
  let quoted = false;
  for (let i = 0; i < source.length; i++) {
    if (quoted && source[i] === '\\') i++;
    else if (source[i] === '"') quoted = !quoted;
    else if (!quoted && source[i] === ':') count++;
  }
  return count;
}

function hasResultMessage(result: unknown): boolean {
  if (!isRecord(result) || !isRecord(result.message)) return false;
  const {text, id, markdown, arguments: args} = result.message;
  return (text !== undefined || id !== undefined) &&
    [text, id, markdown].every(field => field === undefined || typeof field === 'string') &&
    (args === undefined || (Array.isArray(args) && args.every(arg => typeof arg === 'string')));
}

type SarifRun = Record<string, unknown> & {tool: {driver: Record<string, unknown>}; results?: Record<string, unknown>[]};
function isSarifReport(value: unknown): value is {runs: SarifRun[]} {
  return isRecord(value) && value.version === '2.1.0' && Array.isArray(value.runs) && value.runs.length > 0 &&
    value.runs.every(run => isRecord(run) && isRecord(run.tool) && isRecord(run.tool.driver) &&
      typeof run.tool.driver.name === 'string' && run.tool.driver.name.length > 0 &&
      (run.results === undefined || (Array.isArray(run.results) && run.results.every(hasResultMessage))));
}

/** Check the upload envelope and references without duplicating the CLI's SARIF contract. */
export function parseSarif(bytes: Buffer) {
  const source = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes);
  const value: unknown = JSON.parse(source);
  if (!isSarifReport(value)) throw new Error('Invalid SARIF report.');

  let members = 0;
  const pending: unknown[] = [value];
  while (pending.length) {
    const item = pending.pop();
    if (Array.isArray(item)) { for (const child of item) pending.push(child); }
    else if (isRecord(item)) {
      for (const [key, child] of Object.entries(item)) {
        members++;
        if (key === 'externalPropertyFileReferences' || key === 'originalUriBaseIds')
          throw new Error('External SARIF references are unsupported.');
        if (key === 'artifactLocation') {
          if (!isRecord(child) || typeof child.uri !== 'string' || child.uriBaseId !== undefined || child.index !== undefined ||
              /^[a-z][a-z0-9+.-]*:/iu.test(child.uri) ||
              !safeSourcePath(decodeURIComponent(child.uri))) throw new Error('Unsafe SARIF source location.');
        }
        if (typeof child === 'object' && child !== null) pending.push(child);
      }
    }
  }
  if (members !== memberCount(source)) throw new Error('Duplicate SARIF object member.');
  return value;
}
