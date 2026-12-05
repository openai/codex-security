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
const gnu = { magic: "ustar ", version: " \0" };
const invalid = "invalid tar entry";
const sparse = "unsupported sparse entry";

function readme(
  text: string,
  options: Omit<Parameters<typeof tarRecord>[1], "name"> = {},
) {
  return tarRecord(Buffer.from(text), { name: readmePath, ...options });
}

test.each([" ", " \0", "\0"])(
  "accepts octal sizes ending in %j",
  (terminator) => {
    const member = readme("01234567", { sizeField: octal(8, 12, terminator) });
    expect(read(member).entries).toEqual([{ path: readmePath, size: 8 }]);
  },
);

test("accepts a blank V7 size and a null regular typeflag", () => {
  const member = readme("", {
    type: 0,
    magic: "\0".repeat(6),
    version: "\0\0",
    sizeField: Buffer.alloc(12),
  });
  expect(read(member).entries).toEqual([{ path: readmePath, size: 0 }]);
});

test("reads POSIX prefixes but ignores timestamps in that region of GNU headers", () => {
  const prefix = `package/${"nested/".repeat(20)}deep`;
  const result = read(
    tarRecord(Buffer.from("a"), { name: "README.md", prefix }),
    readme("bb", { ...gnu, prefix: "00000000000" }),
  );
  expect(result.entries).toEqual([
    { path: `${prefix}/README.md`, size: 1 },
    { path: readmePath, size: 2 },
  ]);
});

test("rejects unsupported types and malformed PAX headers", () => {
  for (const type of [0x31, 0x32, 0x33, 0x34, 0x36, 0x44, 0x4b, 0x67, 0x78])
    expect(() => read(readme("x", { type }))).toThrow(invalid);
});

test("directories must be empty", () => {
  const directory = { name: "package/", type: 0x35 };
  expect(read(tarRecord(Buffer.alloc(0), directory)).entries).toEqual([
    { path: "package/", size: 0 },
  ]);
  expect(() => read(tarRecord(Buffer.from("x"), directory))).toThrow(invalid);
});

test("GNU long names apply to one member", () => {
  expect(
    read(gnuLongName(longPath), readme("a"), readme("bb")).entries,
  ).toEqual([
    { path: longPath, size: 1 },
    { path: readmePath, size: 2 },
  ]);
});

test("a local PAX path and size override the global path for just one member", () => {
  const global = paxExtension(
    { path: longPath, "SCHILY.xattr.user.note": "sparse" },
    0x67,
  );
  const local = paxExtension({ path: "package/LICENSE", size: "3" });
  const result = read(
    global,
    readme("a"),
    local,
    readme("abc", { sizeField: octal(0, 12) }),
    readme("bb"),
  );
  expect(result.entries).toEqual([
    { path: longPath, size: 1 },
    { path: "package/LICENSE", size: 3 },
    { path: longPath, size: 2 },
  ]);
});

test("npm uses a local PAX path that follows a different GNU long name", () => {
  const result = read(
    gnuLongName(longPath),
    paxExtension({ path: "package/LICENSE" }),
    readme("abc"),
  );
  expect(result.npmFiles.get("package/LICENSE")).toEqual(Buffer.from("abc"));
});

test("rejects old GNU sparse files and hidden sparse fields in regular GNU members", () => {
  expect(() => read(readme("x", { ...gnu, type: 0x53 }))).toThrow(sparse);
  // Map, continuation flag and logical length at their fixed GNU offsets.
  for (const offset of [386, 482, 483]) {
    const prefix = "\0".repeat(offset - 345) + "\x01";
    expect(() => read(readme("x", { ...gnu, prefix }))).toThrow(sparse);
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
    expect(() => read(paxExtension(attributes), readme("x"))).toThrow(sparse);
  expect(() =>
    read(paxExtension({ "GNU.sparse.map": "0,4" }, 0x67), readme("x")),
  ).toThrow(sparse);
});

test("rejects trailing sparse metadata even when the attribute is reset", () => {
  const payload = Buffer.concat([
    paxRecords({ "GNU.sparse.map": "0,4" }),
    paxRecords({ "GNU.sparse.map": "" }),
  ]);
  const reset = tarRecord(payload, { name: "PaxHeaders/readme", type: 0x78 });
  expect(() => read(readme("data"), reset)).toThrow(sparse);
});

test("rejects binary and non-octal sizes", () => {
  const base256 = Buffer.alloc(12);
  base256[0] = 0x80;
  base256[11] = 1;
  for (const sizeField of [base256, Buffer.from("00000000008\0")])
    expect(() => read(readme("x", { sizeField }))).toThrow(invalid);
});

test("rejects mixed GNU and POSIX ustar signatures", () => {
  expect(() => read(readme("x", { magic: gnu.magic }))).toThrow(invalid);
  expect(() => read(readme("x", { version: gnu.version }))).toThrow(invalid);
});

test("zero blocks separate members, and a zeroed partial block can end the archive", () => {
  const first = readme("x");
  first[first.length - 1] = 1; // Nonzero member padding.
  const last = tarRecord(Buffer.from("yz"), { name: "package/LICENSE" });
  const result = read(
    first,
    Buffer.alloc(2 * blockSize),
    last,
    Buffer.alloc(blockSize - 1),
  );
  expect(result.entries).toEqual([
    { path: readmePath, size: 1 },
    { path: "package/LICENSE", size: 2 },
  ]);
  expect(() => read(last, Buffer.from([1]))).toThrow(invalid);
  expect(() => read(last.subarray(0, blockSize))).toThrow(invalid);
});

function expectDisclosure(...members: Buffer[]) {
  expect(() => {
    const { files, metadata } = read(...members);
    assertPublicPackageContents(files, Buffer.concat(metadata));
  }).toThrow("internal reference");
}

test("checks private markers throughout payloads, extended headers and padding", () => {
  const marker = "go/example";
  expectDisclosure(readme(marker, gnu));
  expectDisclosure(gnuLongName(`${longPath}\0${marker}`), readme("x"));
  expectDisclosure(paxExtension({ comment: marker }), readme("x"));
  expectDisclosure(readme("x", { user: `public\0${marker}` }));
  expectDisclosure(readme("x", { deviceNumbers: Buffer.from(marker) }));
  expectDisclosure(readme("x", { reserved: Buffer.from(marker) }));
  const padded = readme("x");
  padded.write(marker, blockSize + 1);
  expectDisclosure(padded);
});

test("checks markers across concatenated archive metadata", () => {
  const record = readme("Public contents.");
  record.write("go/", record.length - 3);
  expectDisclosure(
    record,
    tarRecord(paxRecords({ uid: "0" }), { name: "example", type: 0x78 }),
  );
});
