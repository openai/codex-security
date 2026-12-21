function unsafeWindows(path: string) {
  return path
    .split("/")
    .some(
      (s) =>
        /[<>:"|?*\x00-\x1f]|[ .]$/.test(s) ||
        /^(con|conin\$|conout\$|prn|aux|nul|(?:com|lpt)[0-9¹²³]|git~[0-9]+)[ ]*(?:\.|$)/i.test(
          s,
        ),
    );
}

export function unsafeSourcePath(path: string, platform = process.platform) {
  return (
    /[\\\0]|^[A-Za-z]:/.test(path) ||
    (platform === "win32" && unsafeWindows(path)) ||
    path.split("/").some((p) => {
      // Match Git's core.protectHFS check for names that can alias .git.
      if (platform === "darwin")
        p = p.replace(/[\u200c-\u200f\u202a-\u202e\u206a-\u206f\ufeff]/g, "");
      return !p || p === "." || p === ".." || /^\.git[ .]*$/i.test(p);
    })
  );
}

// The worker reads source with tools. Oversize blobs exceed this implementation's
// whole-file parser/evidence budget. They remain in the completeness denominator.
export const maxFileBytes = 8 * 1024 * 1024;
