// Changing cwd pins the directory being read. Run in a separate process so
// concurrent solvers never change each other's working directory.
import fs, { type BigIntStats } from "node:fs";
import { join } from "node:path";

type Identity = Pick<BigIntStats, "dev" | "ino">;

const flags =
  fs.constants.O_RDONLY |
  (fs.constants.O_NOFOLLOW || 0) |
  (fs.constants.O_NONBLOCK || 0);
const stat = (name: string) => fs.lstatSync(name, { bigint: true });
const same = (a: Identity, b: Identity) =>
  a.dev === b.dev && a.ino === b.ino && a.ino !== 0n;

function changed() {
  throw new Error("Candidate checkout changed while taking its snapshot.");
}

function checkDirectory(expected: Identity) {
  const current = stat(".");
  if (!current.isDirectory() || !same(current, expected)) changed();
}

function copyFile(name: string, output: string, selected: BigIntStats) {
  const input = fs.openSync(name, flags);
  try {
    const opened = fs.fstatSync(input, { bigint: true });
    if (!opened.isFile() || opened.ino !== selected.ino) changed();
    if (!same(opened, selected)) {
      // Windows can number the device differently for a path and a handle.
      // Match a second checked handle, as well as the selected path identity.
      if (process.platform !== "win32" || !same(stat(name), selected))
        changed();
      const reference = fs.openSync(name, flags);
      try {
        if (!same(opened, fs.fstatSync(reference, { bigint: true }))) changed();
      } finally {
        fs.closeSync(reference);
      }
    }
    const target = fs.openSync(output, "wx", 0o600);
    try {
      const buffer = Buffer.alloc(64 * 1024);
      let count;
      while ((count = fs.readSync(input, buffer, 0, buffer.length, null))) {
        let offset = 0;
        while (offset < count)
          offset += fs.writeSync(target, buffer, offset, count - offset);
      }
      fs.fchmodSync(target, Number(selected.mode & 0o777n));
    } finally {
      fs.closeSync(target);
    }
  } finally {
    fs.closeSync(input);
  }
}

function copyDirectory(
  name: string,
  output: string,
  selected: Identity,
  root = false,
) {
  const parent = process.cwd();
  const parentIdentity = stat(".");
  process.chdir(name);
  // A rename or link replacement cannot redirect reads: cwd is now pinned,
  // and we check its identity before reading any children.
  checkDirectory(selected);
  fs.mkdirSync(output, { mode: 0o700 });
  for (const child of fs.readdirSync(".")) {
    if (child.toLowerCase() === ".git") {
      if (root) continue;
      throw new Error("The patch cannot export nested Git repositories.");
    }
    const entry = stat(child);
    const target = join(output, child);
    if (entry.isDirectory()) copyDirectory(child, target, entry);
    else if (entry.isSymbolicLink())
      fs.symlinkSync(fs.readlinkSync(child), target);
    else if (entry.isFile()) copyFile(child, target, entry);
    else throw new Error("Unsupported candidate file: " + child);
  }
  fs.chmodSync(output, Number(stat(".").mode & 0o777n));
  process.chdir(parent);
  checkDirectory(parentIdentity);
}

const [source, destination, device, inode] = process.argv.slice(2);
if (!source || !destination || !device || !inode)
  throw new Error("Missing snapshot paths or source directory identity.");
copyDirectory(
  source,
  destination,
  { dev: BigInt(device), ino: BigInt(inode) },
  true,
);
