/* Generated from plugin repository-origin.ts. Run `pnpm generate:models`. */
// Compare repository paths without retaining user names or credentials. Keep
// project names case-sensitive, including the portion after the host.
export function repositoryOrigin(remote: string | null) {
  if (!remote) return;
  const scp = !remote.includes("://");
  const match = scp
    ? /^((?:[^:/?#]+@)?\[[0-9a-fA-F:.]+\]|[^:/?#]+):([^?#]+)$/u.exec(remote)
    : /^(?:https|ssh):\/\/([^/?#]+)(\/[^?#]*)$/iu.exec(remote);
  if (!match) return;
  const authority = match[1]!;
  const rawPath = match[2]!;
  if (
    /[\/\\?#@:\s\p{Cc}]/u.test(
      authority.replace(/[@:]/gu, "").normalize("NFKC"),
    )
  )
    return;
  // Validate the port and authority with URL, but compare the literal host.
  // URL.hostname encodes Unicode differently for HTTPS and SSH.
  const url = URL.parse(scp ? "ssh://" + authority : remote);
  if (!url?.hostname || authority.endsWith(":")) return;
  let host = url.hostname.startsWith("[")
    ? url.hostname
    : authority.slice(authority.lastIndexOf("@") + 1).replace(/:\d+$/u, "");
  if (url.port && url.port !== (url.protocol === "ssh:" ? "22" : "443"))
    host += ":" + url.port;
  let start = 0;
  let end = rawPath.length;
  while (rawPath[start] === "/") start++;
  while (end > start && rawPath[end - 1] === "/") end--;
  const path = rawPath.slice(start, end).replace(/\.git$/u, "");
  if (path) return JSON.stringify([host.toLowerCase(), path]);
}
