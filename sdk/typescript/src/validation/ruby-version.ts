const release =
  /^\d+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/u;
// Gemfile.lock appends the platform of a native gem, as in 1.16.2-x86_64-linux.
// On a bare platform such as rc1-solaris2.8, rc1 belongs to the version.
const unixCpu =
  /(?:x86(?:_64)?|i\d86|i86pc|x64|amd64|arm(?:64|v\d+l?)?|aarch64|sparc(?:64|v9)?|(?:powerpc|ppc)(?:64)?|rs6000|riscv64)/;
const unixOs =
  /(?:(?:aix|openbsd|solaris)(?:-?\d+(?:\.\d+)?)?|cygwin|netbsdelf)/;
const platform = new RegExp(
  [
    /-(?:universal-)?java(?:-[\d.]+)?$/.source,
    /-(?:wasm(?:32|64)-)?wasi$/.source,
    /-(?:(\w+)-)?(?:linux|darwin|mingw|mswin|freebsd)(?:[-\d.][\w.-]*)?$/
      .source,
    `-(?:${unixCpu.source}-)?${unixOs.source}$`,
  ].join("|"),
  "u",
);

function parse(version: string) {
  const raw = version.trim();
  // Reject invalid characters before searching for a platform suffix.
  if (/[^\w.-]/u.test(raw)) return;
  // RubyGems accepts arbitrary CPUs. Keep common prerelease labels when
  // callers supply 1.2.3-rc1-linux instead of the normalized 1.2.3.pre.rc1-linux.
  const text = raw.replace(platform, (_, prefix?: string) =>
    prefix && /^(?:alpha|beta|pre|rc)\d*$/iu.test(prefix) ? `-${prefix}` : "",
  );
  if (!release.test(text)) return;
  const segments = Array.from(
    text.replaceAll("-", ".pre.").matchAll(/\d+|[A-Za-z]+/gu),
    ([part]) => (/^\d/u.test(part) ? BigInt(part) : part),
  );
  // Zeros before the first letter and at the end do not count.
  const letter = segments.findIndex((part) => typeof part === "string");
  const split = letter < 0 ? segments.length : letter;
  return [segments.slice(0, split), segments.slice(split)].flatMap((part) =>
    part.slice(0, part.findLastIndex((segment) => segment !== 0n) + 1),
  );
}

export function compareRubyVersions(left: string, right: string) {
  const a = parse(left);
  const b = parse(right);
  if (!a || !b) return;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0n;
    const y = b[i] ?? 0n;
    if (x === y) continue;
    // Letters mark a prerelease and sort before any number.
    if (typeof x !== typeof y) return typeof x === "string" ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}
