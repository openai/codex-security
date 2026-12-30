const release =
  /^\d+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/u;
// A native gem can end in -rc1-linux or -rc1-x86_64-linux. Only remove a
// recognized CPU immediately before an OS, preserving other prerelease tags.
const osSuffix =
  /-(?:(?:aix|darwin|freebsd|java|openbsd|solaris)(?:-?\d+(?:\.\d+)*)?|cygwin|netbsdelf|linux(?:-\w+)?|(?:mingw|mswin)\d*(?:[-_][\w.-]+)?)$/u;
const cpuSuffix =
  /-(?:universal(?:\.x86_64)?|x86(?:_64h?)?|i\d86|i86pc|ia64|x64|amd64|arm(?:64e?|64_32|v\d+[a-z]*|hf|el)?|aarch64(?:_be)?|sparc(?:64|v9)?|(?:powerpc|ppc)(?:64(?:le)?)?|rs6000|riscv(?:32|64)|s390x?|alpha|hppa|m68k|sh4|loongarch64|mips(?:64)?(?:el)?)$/u;

function parse(version: string) {
  const raw = version.trim();
  // Reject invalid characters before searching for a platform suffix.
  if (/[^\w.-]/u.test(raw)) return;
  const os = osSuffix.exec(raw);
  const text = os
    ? raw.slice(0, os.index).replace(cpuSuffix, "")
    : raw.replace(/-(?:wasm(?:32|64)-)?wasi$/u, "");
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
