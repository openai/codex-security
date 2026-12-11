export function packageEnvironment(home, extraKeys = []) {
  return {
    ...Object.fromEntries(
      [
        "PATH",
        "Path",
        "SystemRoot",
        "WINDIR",
        "ComSpec",
        "PATHEXT",
        "TMP",
        "TEMP",
        "TMPDIR",
        ...extraKeys,
      ]
        .filter((key) => process.env[key] !== undefined)
        .map((key) => [key, process.env[key]]),
    ),
    HOME: home,
    USERPROFILE: home,
    CODEX_HOME: home,
  };
}

export const readOnlyProfile = {
  type: "managed",
  file_system: {
    type: "restricted",
    entries: [
      { path: { type: "special", value: { kind: "root" } }, access: "read" },
    ],
  },
  network: "restricted",
};
