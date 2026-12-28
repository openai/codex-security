/** Git decodes URI escapes once except for NUL, and sends SCP bytes literally. */
export function gitTransportBytes(raw: string, scpStyle: boolean): string {
  const bytes = Buffer.from(raw).toString("latin1");
  return scpStyle
    ? bytes
    : bytes.replace(/%(?!00)([\da-f]{2})/giu, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
}

/** Decode unreserved bytes without introducing separators or dot segments. */
export function httpPathSegment(segment: string): string {
  const spelling = segment.replace(/\P{ASCII}+/gu, (text) =>
    encodeURIComponent(text.toWellFormed()),
  );
  const decoded = spelling.replace(
    /%([0-9a-f]{2})/giu,
    (escape, hex: string) => {
      const byte = String.fromCharCode(parseInt(hex, 16));
      return /^[a-z0-9._~-]$/iu.test(byte) ? byte : escape.toUpperCase();
    },
  );
  return decoded === "." || decoded === ".." ? segment.toUpperCase() : decoded;
}

/** Represent upload-pack path bytes relative to an HTTP repository origin. */
export function gitPathToHttpPath(bytes: string): string {
  return bytes
    .replace(/^\//u, "")
    .replace(
      /[%\x00-\x20\x7f-\xff]/gu,
      (byte) =>
        "%" + byte.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"),
    );
}

export function isGitHubCloudHost(host: string): boolean {
  return host === "github.com" || host.endsWith(".ghe.com");
}

/** Ignore the optional DNS root dot for provider classification only. */
export function gitServiceHostname(hostname: string): string {
  return hostname.replace(/\.$/u, "");
}

export function isPublicGitHost(host: string): boolean {
  return (
    isGitHubCloudHost(host) || host === "gitlab.com" || host === "bitbucket.org"
  );
}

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
  // Git splits an SSH authority after URL decoding. An escaped slash
  // changes which host is contacted before any repository path is read.
  if (/^ssh:\/\//iu.test(remote) && /%2f/iu.test(authority)) return;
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
  const hostname = (
    url.hostname.startsWith("[")
      ? url.hostname
      : authority.slice(authority.lastIndexOf("@") + 1).replace(/:\d+$/u, "")
  ).toLowerCase();
  let host = hostname;
  if (url.port && url.port !== (url.protocol === "ssh:" ? "22" : "443"))
    host += ":" + url.port;
  // Compare the paths sent to the server. HTTPS preserves escaped
  // separators, SSH decodes them and SCP passes percent signs literally.
  const rawPath =
    url.protocol === "https:"
      ? match[2]!.replace(/[^/]+/gu, httpPathSegment)
      : gitPathToHttpPath(gitTransportBytes(match[2]!, scp));
  let start = 0;
  let end = rawPath.length;
  while (rawPath[start] === "/") start++;
  while (end > start && rawPath[end - 1] === "/") end--;
  const trimmed = rawPath.slice(start, end);
  // Custom servers can distinguish /repo from /repo.git.
  // Removing a suffix must not turn a repository name into a dot segment.
  const path =
    isPublicGitHost(gitServiceHostname(hostname)) &&
    !/(?:^|\/)\.{1,2}\.git$/u.test(trimmed)
      ? trimmed.replace(/\.git$/u, "")
      : trimmed;
  if (path) return JSON.stringify([host, path]);
}
