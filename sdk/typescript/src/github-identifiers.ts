import { isGitHubCloudHost } from "./git-remote.js";

// Keep /i without /u so ASCII ranges exclude Unicode aliases such as K and ſ.
export const GHSA_ID = /^GHSA(?:-[a-z0-9]{4}){3}$/i;

export function isGhsaId(value: unknown, expected?: string): value is string {
  return (
    typeof value === "string" &&
    GHSA_ID.test(value) &&
    (expected === undefined || value.toLowerCase() === expected.toLowerCase())
  );
}

export const structuredGitHubId =
  /^[^/]+\/[^/]+\/[^/]+\/(?:dependabot|code-scanning|security-advisory)\//u;

export function githubRepositoryParts(
  value: string,
): [string, string] | undefined {
  const match = /^([a-z0-9_.-]+)\/([a-z0-9_.-]+)$/i.exec(value);
  if (match && !match.slice(1).some((part) => /^\.{1,2}$/u.test(part)))
    return [match[1]!, match[2]!];
}

// GitHub hostnames can be internationalized. Repository paths must be ASCII
// before case folding, or a name like Kit would match kit.
export function githubClaimKey(value: unknown) {
  if (
    typeof value === "string" &&
    /^\p{ASCII}+$/u.test(value.replace(/^https?:\/\/[^/]+/iu, ""))
  )
    return value.toLowerCase();
}

export function githubApiBase(host: string) {
  host = host.toLowerCase();
  return isGitHubCloudHost(host.replace(/:\d+$/u, ""))
    ? `https://api.${host}`
    : `https://${host}/api/v3`;
}

export function githubSourceUrl(value: string): {
  parsed: URL;
  host: string;
  origin: string;
} {
  const parsed = new URL(value);
  const origin = /^(https?:\/\/([^/?#]+))/iu.exec(value);
  if (!origin) throw new Error("GitHub evidence URL must be an HTTP(S) link.");
  // URL.origin/host remove explicit default ports; Cloud keeps those distinct.
  return { parsed, host: origin[2]!.toLowerCase(), origin: origin[1]! };
}

/** Check both collected instances and saved alerts against the selected source. */
export function codeScanningLink(
  url: string,
  selectedHost: unknown,
  repository: string,
  number: number,
) {
  const { parsed, host, origin } = githubSourceUrl(url);
  if (
    selectedHost !== undefined &&
    (typeof selectedHost !== "string" || selectedHost.toLowerCase() !== host)
  )
    throw new Error("GitHub alert URL does not match the selected host.");
  const name = repository.toLowerCase();
  const path = parsed.pathname.toLowerCase();
  const alert = `code-scanning/${number}`;
  if (path !== `/${name}/${alert}` && path !== `/${name}/security/${alert}`)
    throw new Error(
      "GitHub alert URL does not match the selected repository and alert.",
    );
  return { origin, host, prefix: `${host}/${name}/${alert}/` };
}

/** GitHub can supply an API URL alongside the browser link, or on its own. */
export function checkCodeScanningApiUrl(
  url: unknown,
  host: string,
  repository: string,
  number: number,
) {
  if (url === undefined) return;
  const expected = `${githubApiBase(host)}/repos/${repository.toLowerCase()}/code-scanning/alerts/${number}`;
  if (
    typeof url !== "string" ||
    githubClaimKey(url.split(/[?#]/u, 1)[0]!.replace(/\/$/u, "")) !== expected
  )
    throw new Error(
      "GitHub alert API URL does not match the selected host, repository and alert.",
    );
}
