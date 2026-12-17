// Keep /i without /u so ASCII ranges exclude Unicode aliases such as K and ſ.
export const GHSA_ID = /^GHSA(?:-[a-z0-9]{4}){3}$/i;

export function githubRepositoryParts(
  value: string,
): [string, string] | undefined {
  const match = /^([a-z0-9_.-]+)\/([a-z0-9_.-]+)$/i.exec(value);
  if (match && !match.slice(1).some((part) => /^\.{1,2}$/u.test(part)))
    return [match[1]!, match[2]!];
}
