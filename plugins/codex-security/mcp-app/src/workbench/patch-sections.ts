import { hash } from "node:crypto";

// Git can report success for a prefix of a patch. Parse the headers and
// hunk lengths independently so every advertised file is accounted for.
const missing =
  "The remediation patch omits file content. Generate a complete binary diff with Git's --binary option.";
const submodule =
  "A remediation patch cannot update Git submodules. Regenerate without gitlink changes.";
const quoted = /"((?:[^"\\]|\\(?:[abfnrtv"\\]|[0-3][0-7]{2}))*)"/;
const quotedStart = new RegExp("^" + quoted.source + "(?= )");
const quotedEnd = new RegExp(" " + quoted.source + "$");
const escapeCodes: Record<string, string> = {
  a: "\x07",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
  v: "\v",
};

function decode(name: string) {
  const tab = name.indexOf("\t");
  const value = tab < 0 ? name : name.slice(0, tab);
  return value.startsWith('"') && value.endsWith('"')
    ? value
        .slice(1, -1)
        .replace(/\\([0-3][0-7]{2}|.)/g, (_, code: string) =>
          code.length === 3
            ? String.fromCharCode(parseInt(code, 8))
            : (escapeCodes[code] ?? code),
        )
    : value;
}
function stripped(value: string) {
  return value.slice(value.indexOf("/") + 1);
}
function matches(header: string, before: string, after: string) {
  const old = decode(before),
    next = decode(after);
  const expected = old === "/dev/null" ? next : old;
  const space = header.indexOf(" ");
  const split =
    quotedStart.exec(header)?.[0].length ??
    quotedEnd.exec(header)?.index ??
    (old === "/dev/null" && header.endsWith(" " + next)
      ? header.length - next.length - 1
      : space === header.lastIndexOf(" ")
        ? space
        : expected.includes("/")
          ? header.indexOf("/") + 1 + stripped(expected).length
          : expected.length);
  return (
    header[split] === " " &&
    (old === "/dev/null" ||
      stripped(decode(header.slice(0, split))) === stripped(old)) &&
    (next === "/dev/null" ||
      stripped(decode(header.slice(split + 1))) === stripped(next))
  );
}

function mailStart(lines: string[]) {
  const first = lines.findIndex((line) => line.startsWith("diff --git "));
  if (first === -1) return 0;
  // A message can itself quote a header. Locate the diffstat before the
  // first hunk, where a deleted line can also resemble its separator.
  for (let i = 0; ; i++) {
    const line = lines[i];
    if (line === undefined || line.startsWith("@@ -")) break;
    if (line !== "---" || !lines[i + 1]?.startsWith(" ")) continue;
    while (lines[i + 1]?.startsWith(" ")) i++;
    if (
      lines[i + 1] === "" &&
      /^(diff --git |Submodule )/.test(lines[i + 2] ?? "")
    )
      return i + 2;
  }
  const file = lines.findIndex(
    (line, i) =>
      line.startsWith("diff --git ") &&
      /^(?:index |--- |@@ |old mode|new mode|new file|deleted file|(?:dis)?similarity index|(?:rename|copy) |GIT binary patch|Binary files |Files |Only in )/.test(
        lines[i + 1] ?? "",
      ),
  );
  if (
    file >= 0 &&
    lines[file] === lines[first] &&
    !lines[file - 1] &&
    /^(?:index [0-9a-f]+\.\.[0-9a-f]+ 100(?:644|755)|old mode 100(?:644|755)\nnew mode 100(?:644|755)\nindex [0-9a-f]+\.\.[0-9a-f]+)\n(?:--- |GIT binary patch)/.test(
      lines.slice(file + 1, file + 5).join("\n"),
    )
  )
    return file;
  const summary = lines.findIndex((line) => line.startsWith("Submodule "));
  return lines[first - 1] && summary >= 0 && summary < first ? summary : first;
}

function verifyIndex(
  lines: string[],
  start: number,
  objectWidth: () => number,
) {
  let index: RegExpExecArray | null = null,
    i = start;
  let line = lines[i];
  while (line !== undefined && /^(?!diff )[a-z]/.test(line)) {
    index ??= /^index ([^\s.]+)\.\.([^\s.]+)(?: [0-7]+[ \t]*)?$/.exec(line);
    line = lines[++i];
  }
  const before = index?.[1],
    after = index?.[2];
  if (!before || !after) {
    if (line === "GIT binary patch")
      throw new Error(
        "A binary patch requires an index line with full object IDs.",
      );
    return;
  }
  if (line === "GIT binary patch") {
    const width = objectWidth();
    if (
      before.length !== width ||
      after.length !== width ||
      !/^[a-f0-9]+$/i.test(before + after)
    )
      throw new Error(
        "A binary patch requires full object IDs in the selected target's Git object format.",
      );
    return;
  }
  if (
    line?.startsWith("@@ ") ||
    (line?.startsWith("--- ") &&
      lines[i + 1]?.startsWith("+++ ") &&
      lines[i + 2]?.startsWith("@@ "))
  )
    return;
  const old = before.toLowerCase(),
    next = after.toLowerCase();
  const blob =
    lines[start]?.startsWith("deleted file mode ") && /^0+$/.test(next)
      ? old
      : lines[start]?.startsWith("new file mode ") && /^0+$/.test(old)
        ? next
        : undefined;
  if (blob !== undefined) {
    if (
      !["sha1", "sha256"].some((algorithm) =>
        hash(algorithm, "blob 0\0").startsWith(blob),
      )
    )
      throw new Error(missing);
  } else if (!old.startsWith(next) && !next.startsWith(old))
    throw new Error(missing);
}

export function checkPatchSections(bytes: Buffer, objectWidth: () => number) {
  // Preserve every original filename byte, including non-UTF-8 sequences.
  const lines = bytes.toString("latin1").split(/\r?\n/);
  if (!lines.at(-1)) lines.pop();
  const mail =
    /^From (?:[0-9a-f]{40}|[0-9a-f]{64}) Mon Sep 17 00:00:00 2001$/.test(
      lines[0] ?? "",
    );
  const headers: number[] = [];
  let sections = 0,
    old = 0,
    next = 0,
    header = "",
    summary = false,
    expectHunk = false;
  for (let i = mail ? mailStart(lines) : 0; ; i++) {
    const line = lines[i];
    if (line === undefined) break;
    if (old || next) {
      if (line.startsWith("\\ ")) continue;
      if (line === "" || line[0] === " " || line[0] === "-") old--;
      if (line === "" || line[0] === " " || line[0] === "+") next--;
      if (!/^(?:[ +\-]|$)/.test(line) || old < 0 || next < 0)
        throw new Error(missing);
      expectHunk = true;
      continue;
    }
    if (expectHunk && line.startsWith("\\ ")) continue;
    const hunk = /^@@ -[0-9]+(?:,([0-9]+))? \+[0-9]+(?:,([0-9]+))? @@/.exec(
      line,
    );
    if (expectHunk && !hunk && /^@@ -(?:[0-9]|$)/.test(line))
      throw new Error(missing);
    expectHunk = !!sections && line.startsWith("+++ ");
    if (mail && sections && line === "-- ") break;
    if (line.startsWith("Submodule ")) summary = true;
    if (
      summary &&
      / (?:contains (?:modified|untracked) content|[0-9a-f]+\.{2,3}[0-9a-f]+(?: \([a-z ]+\):?|:))$/.test(
        line,
      )
    )
      throw new Error(submodule);
    if (line.startsWith("diff --git ")) {
      sections++;
      summary = false;
      header = line.slice(11);
      headers.push(i + 1);
      continue;
    }
    if (line.startsWith("--- ")) {
      summary = false;
      const after = lines[i + 1];
      if (
        !header ||
        (after?.startsWith("+++ ") &&
          !matches(header, line.slice(4), after.slice(4)))
      )
        sections++;
      header = "";
      continue;
    }
    if (header) {
      if (
        /^(?:index|old mode|new mode|new file mode|deleted file mode) /.test(
          line,
        )
      ) {
        if (/ 0*16[0-7]{4}(?:\s|$)/.test(line)) throw new Error(submodule);
        if (!line.startsWith("index ") && !/ [0-7]{6}[ \t]*$/.test(line))
          throw new Error(missing);
        continue;
      }
      if (
        /^(?:(?:dis)?similarity index|(?:rename|copy) (?:from|to)) /.test(line)
      )
        continue;
      header = "";
    }
    if (hunk) {
      old = Number(hunk[1] ?? 1);
      next = Number(hunk[2] ?? 1);
    } else if (
      (/^(?:Binary files |Files )/.test(line) &&
        line.endsWith(" differ") &&
        line.includes(" and ")) ||
      (line.startsWith("Only in ") && line.includes(": "))
    )
      throw new Error(missing);
  }
  if (old || next) throw new Error(missing);
  return (stats: Buffer) => {
    let count = 0;
    for (const byte of stats) if (byte === 0) count++;
    if (count !== sections) throw new Error(missing);
    for (const start of headers) verifyIndex(lines, start, objectWidth);
  };
}
