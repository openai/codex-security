import { expect, test } from "bun:test";
import { assertPublicPackageContents } from "../scripts/package-public-content.mjs";
import { readTarArchive } from "../scripts/package-tar-entries.mjs";
import {
  blockSize,
  gnuLongName,
  octal,
  paxExtension,
  paxRecords,
  tarRecord,
} from "./package-tar-fixtures.js";

function read(...members: Buffer[]) {
  return readTarArchive(Buffer.concat(members));
}

const readmePath = "package/README.md";
const longPath = `package/${"nested/".repeat(20)}README.md`;
const v7 = { magic: "", version: "" };
const gnu = { magic: "ustar ", version: " \0" };
const invalid = "invalid tar entry";
const sparse = "unsupported sparse entry";

type MemberOptions = Partial<Parameters<typeof tarRecord>[1]>;
function file(text: string, options: MemberOptions = {}) {
  return tarRecord(Buffer.from(text), { name: readmePath, ...options });
}

function text(files: Map<string, Buffer>) {
  return Object.fromEntries(
    Array.from(files, ([path, bytes]) => [path, bytes.toString()]),
  );
}

test("reads V7, POSIX and GNU members at their declared byte offsets", () => {
  // This POSIX prefix extends across the offsets used for GNU sparse fields.
  const prefix = `package/${"nested/".repeat(20)}deep`;
  const path = `${prefix}/README.md`;
  const padded = file("01234567", {
    ...gnu,
    prefix: "00000000000",
    sizeField: octal(8, 12, " "),
  });
  padded[padded.length - 1] = 1;
  const result = read(
    file("", { name: "package/", type: 0x35 }),
    file("", { ...v7, name: "blank", type: 0, sizeField: Buffer.alloc(12) }),
    file("café", {
      name: "README.md",
      prefix,
      sizeField: octal(5, 12, " \0"),
    }),
    padded,
    Buffer.alloc(blockSize),
    file("end", {
      name: "last",
      sizeField: octal(3, 12, "\0"),
    }),
    Buffer.alloc(blockSize - 1),
  );
  expect(result.entries).toEqual([
    { path: "package/", size: 0 },
    { path: "blank", size: 0 },
    { path, size: 5 },
    { path: readmePath, size: 8 },
    { path: "last", size: 3 },
  ]);
  const expected = {
    blank: "",
    [path]: "café",
    [readmePath]: "01234567",
    last: "end",
  };
  expect(text(result.files)).toEqual(expected);
  expect(text(result.npmFiles)).toEqual(expected);
});

test("npm retains a file when a global size shortens a local PAX comment", () => {
  const result = read(
    paxExtension({ size: "5" }, 0x67),
    paxExtension({ comment: "hello" }),
    file("hello"),
  );
  expect(result.matchesNpm).toBe(true);
});

test("npm reads the first PAX header even when its name begins with compression magic", () => {
  for (const name of [
    Buffer.from([0x1f, 0x8b]),
    Buffer.from([0x28, 0xb5, 0x2f, 0xfd]),
  ]) {
    const result = read(
      tarRecord(paxRecords({ path: readmePath }), { name, type: 0x78 }),
      file("ok", { name: "placeholder" }),
    );
    expect(text(result.npmFiles)).toEqual({ [readmePath]: "ok" });
    expect(result.matchesNpm).toBe(true);
  }
});

test("detects a duplicate npm member even when the final path and bytes agree", () => {
  const name = Buffer.alloc(blockSize);
  name.write("ok");
  const member = file("ab", { name: "ok" });
  // npm applies the global size to the GNU long name and sees the embedded member.
  const result = read(
    paxExtension({ size: "2" }, 0x67),
    tarRecord(Buffer.concat([name, member]), {
      name: "././@LongLink",
      type: 0x4c,
    }),
    member,
  );
  expect(result.entries).toEqual([{ path: "ok", size: 2 }]);
  expect(text(result.npmFiles)).toEqual({ ok: "ab" });
  expect(result.matchesNpm).toBe(false);
});

test("a repeated member after the end marker differs from npm's inventory", () => {
  const member = file("first");
  const result = read(member, Buffer.alloc(2 * blockSize), member);
  expect(result.entries).toHaveLength(2);
  expect(text(result.npmFiles)).toEqual({ [readmePath]: "first" });
  expect(result.matchesNpm).toBe(false);
});

test("npm skips a leading zero block and stops at two consecutive zero blocks", () => {
  const { files, npmFiles, matchesNpm } = read(
    Buffer.alloc(blockSize),
    file("first"),
    Buffer.alloc(2 * blockSize),
    file("tail", { name: "last" }),
  );
  expect(text(files)).toEqual({ [readmePath]: "first", last: "tail" });
  expect(text(npmFiles)).toEqual({ [readmePath]: "first" });
  expect(matchesNpm).toBe(false);
});

test("detects global PAX overrides that change the path or bytes npm reads", () => {
  const size = paxExtension({ size: "2" }, 0x67);
  const other = file("hello", { name: "other" });
  for (const [result, installed] of [
    [read(paxExtension({ path: readmePath }, 0x67), other), { other: "hello" }],
    [
      read(size, paxExtension({ path: readmePath, size: "5" }), other),
      { other: "he" },
    ],
    [
      read(size, paxExtension({ size: "5" }), file("hello")),
      { [readmePath]: "he" },
    ],
  ] as const) {
    expect(text(result.files)).toEqual({ [readmePath]: "hello" });
    expect(text(result.npmFiles)).toEqual(installed);
    expect(result.matchesNpm).toBe(false);
  }
});

test("resolves local PAX and GNU names in both archive and npm views", () => {
  const { files, npmFiles } = read(
    paxExtension({ path: "logical" }),
    gnuLongName("installed"),
    file("first"),
    gnuLongName("earlier"),
    paxExtension({ path: "later" }),
    file("second"),
    gnuLongName(longPath + "\0ignored"),
    file("third"),
    file("last"),
  );
  const rest = { later: "second", [longPath]: "third", [readmePath]: "last" };
  expect(text(files)).toEqual({ logical: "first", ...rest });
  expect(text(npmFiles)).toEqual({ installed: "first", ...rest });
});

test("applies global PAX attributes until reset and local overrides to one member", () => {
  const placeholder = { sizeField: octal(0, 12) };
  const { entries, files } = read(
    paxExtension(
      { path: longPath, size: "2", "SCHILY.xattr.user.note": "sparse" },
      0x67,
    ),
    file("ab", placeholder),
    paxExtension({ path: "package/LICENSE", size: "3" }),
    file("abc", placeholder),
    file("ok", placeholder),
    paxExtension({ path: "", size: "" }, 0x67),
    file("tail", { name: "last" }),
  );
  expect(entries).toEqual([
    { path: longPath, size: 2 },
    { path: "package/LICENSE", size: 3 },
    { path: longPath, size: 2 },
    { path: "last", size: 4 },
  ]);
  expect(text(files)).toEqual({
    "package/LICENSE": "abc",
    [longPath]: "ok",
    last: "tail",
  });
});

test("rejects malformed members and unsupported types", () => {
  const binary = Buffer.alloc(12);
  binary[0] = 0x80;
  binary[11] = 1;
  for (const [label, bytes] of [
    ["empty filename", file("x", { name: "" })],
    ["nonempty directory", file("x", { name: "dir/", type: 0x35 })],
    ["directory missing slash", file("", { type: 0x35 })],
    ["file with slash", file("", { name: "dir/" })],
    ["truncated body", file("x").subarray(0, blockSize)],
    ["partial nonzero trailer", Buffer.concat([file("x"), Buffer.from([1])])],
    ["binary size", file("x", { sizeField: binary })],
    ["invalid octal", file("x", { sizeField: Buffer.from("00000000008\0") })],
    ["mixed GNU signature", file("x", { magic: gnu.magic })],
    ["mixed POSIX signature", file("x", { version: gnu.version })],
  ] as const)
    expect(() => read(bytes), label).toThrow(invalid);
  for (const type of [0x31, 0x32, 0x33, 0x34, 0x36, 0x44, 0x4b])
    expect(() => read(file("x", { type })), String(type)).toThrow(invalid);
});

test("rejects malformed PAX records before using their attributes", () => {
  expect(() => read(paxExtension({ size: "1e0" }), file("x"))).toThrow(invalid);
  for (const data of [
    "x",
    "x a=b\n",
    "7 a=b\n",
    "6 a=b!",
    "5 =b\n",
    "5 aa\n",
    "4 a\n6 b=c\n",
  ]) {
    expect(() => read(file(data, { type: 0x78 })), data).toThrow(invalid);
  }
  const malformed = file("6 a=b\n", { type: 0x67 });
  malformed[blockSize] = 0xb6; // High bit set on ASCII '6'.
  expect(() => read(malformed)).toThrow(invalid);
});

test("rejects old GNU sparse files and hidden sparse fields in regular GNU members", () => {
  expect(() => read(file("x", { ...gnu, type: 0x53 }))).toThrow(sparse);
  // Map, continuation flag and logical length at their fixed GNU offsets.
  for (const offset of [386, 482, 483]) {
    const prefix = "\0".repeat(offset - 345) + "\x01";
    expect(() => read(file("x", { ...gnu, prefix }))).toThrow(sparse);
  }
});

test("rejects sparse PAX attributes in local and global headers", () => {
  const sparseAttributes: Record<string, string>[] = [
    { "GNU.sparse": "" },
    { "GNU.sparse.major": "1\0" },
    { "GNU.sparse.name": readmePath },
    { "SCHILY.realsize": "1024" },
    { "SUN.holesdata": " 512 1024" },
  ];
  for (const attributes of sparseAttributes)
    expect(() => read(paxExtension(attributes), file("x"))).toThrow(sparse);
  expect(() =>
    read(paxExtension({ "GNU.sparse.map": "0,4" }, 0x67), file("x")),
  ).toThrow(sparse);
});

test("rejects trailing sparse metadata even when the attribute is reset", () => {
  const payload = Buffer.concat([
    paxRecords({ "GNU.sparse.map": "0,4" }),
    paxRecords({ "GNU.sparse.map": "" }),
  ]);
  const reset = tarRecord(payload, { name: "PaxHeaders/readme", type: 0x78 });
  expect(() => read(file("data"), reset)).toThrow(sparse);
});

function expectDisclosure(...members: Buffer[]) {
  expect(() => {
    const { files, metadata } = read(...members);
    assertPublicPackageContents(files, Buffer.concat(metadata));
  }).toThrow("internal reference");
}

test("checks private markers throughout payloads, extended headers and padding", () => {
  const marker = "go/example";
  expectDisclosure(file(`See ${marker}.`, gnu));
  expect(() => read(file("x", { name: marker }))).toThrow("internal reference");
  expectDisclosure(gnuLongName(`${longPath}\0${marker}`), file("x"));
  expectDisclosure(paxExtension({ comment: marker }), file("x"));
  expectDisclosure(file("x", { user: `public\0${marker}` }));
  expectDisclosure(file("x", { deviceNumbers: Buffer.from(marker) }));
  expectDisclosure(file("x", { reserved: Buffer.from(marker) }));
  const padded = file("x");
  padded.write(marker, blockSize + 1);
  expectDisclosure(padded);
});

test("checks markers across concatenated archive metadata", () => {
  const record = file("Public contents.");
  record.write("go/", record.length - 3);
  expectDisclosure(
    record,
    tarRecord(paxRecords({ uid: "0" }), { name: "example", type: 0x78 }),
  );
});
