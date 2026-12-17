/* Generated from plugin repository-origin.ts. Run `pnpm generate:models`. */
/** Git decodes URI escapes once except for NUL, and sends SCP bytes literally. */
export function gitTransportBytes(raw: string, scpStyle: boolean): string {
  const bytes = Buffer.from(raw).toString("latin1");
  return scpStyle
    ? bytes
    : bytes.replace(/%(?!00)([\da-f]{2})/giu, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
}

/** Decode only URI escapes whose ASCII bytes cannot introduce a delimiter. */
export function decodeUnreserved(value: string): string {
  return value.replace(/%([0-9a-f]{2})/giu, (escape, hex: string) => {
    const byte = String.fromCharCode(parseInt(hex, 16));
    return /^[a-z0-9._~-]$/iu.test(byte) ? byte : escape.toUpperCase();
  });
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
  let host = url.hostname.startsWith("[")
    ? url.hostname
    : authority.slice(authority.lastIndexOf("@") + 1).replace(/:\d+$/u, "");
  if (url.port && url.port !== (url.protocol === "ssh:" ? "22" : "443"))
    host += ":" + url.port;
  // Compare the paths sent to the server. HTTPS preserves escaped
  // separators, SSH decodes them and SCP passes percent signs literally.
  const rawPath =
    url.protocol === "https:"
      ? decodeUnreserved(
          match[2]!.replace(/\P{ASCII}+/gu, (text) =>
            encodeURIComponent(text.toWellFormed()),
          ),
        )
      : gitPathToHttpPath(gitTransportBytes(match[2]!, scp));
  let start = 0;
  let end = rawPath.length;
  while (rawPath[start] === "/") start++;
  while (end > start && rawPath[end - 1] === "/") end--;
  const path = rawPath.slice(start, end).replace(/\.git$/u, "");
  if (path) return JSON.stringify([host.toLowerCase(), path]);
}
