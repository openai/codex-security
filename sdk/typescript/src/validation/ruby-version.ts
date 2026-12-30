const release =
  /^\d+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/u;
const osSuffix =
  /-(?:(?:aix|darwin|freebsd|java|openbsd|solaris)(?:-?\d+(?:\.\d+)*)?|cygwin|netbsdelf|linux(?:-\w+)?|(?:mingw|mswin)\d*(?:[-_][\w.-]+)?)$/u;
// Bundler can write any CPU before the OS. Keep common prerelease labels
// in raw versions like 1.2.4-rc1-linux. Bare alpha is itself a CPU.
const cpuSuffix =
  /-(?!alpha\d+$|(?:beta|dev|nightly|pre|preview|rc|snapshot)\d*$)(?:\w+|universal\.x86_64)$/iu;

export function stripGemPlatform(raw: string) {
  const os = osSuffix.exec(raw);
  return os
    ? raw.slice(0, os.index).replace(cpuSuffix, "")
    : raw.replace(/-(?:wasm(?:32|64)-)?wasi$/u, "");
}

function parse(version: string) {
  const raw = version.trim();
  // Reject invalid characters before searching for a platform suffix.
  if (/[^\w.-]/u.test(raw)) return;
  const text = stripGemPlatform(raw);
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
