// Run in a separate process: cwd pins each source directory while its entries
// are copied. Never traverse a multi-component path in the solver's mutable tree.
// Keeping the program inline also works in the installed plugin's single bundle.
export const snapshotProgram = String.raw`
const fs = require("node:fs");
const path = require("node:path");
const [source, destination, device, inode] = process.argv.slice(1);
const flags = fs.constants.O_RDONLY |
  (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
const stat = name => fs.lstatSync(name, { bigint: true });
const same = (a, b) => a.dev === b.dev && a.ino === b.ino && a.ino !== 0n;
function changed() {
  throw new Error("Candidate checkout changed while taking its snapshot.");
}
function directory(expected) {
  const current = stat(".");
  if (!current.isDirectory() || !same(current, expected)) changed();
}
function copyFile(name, output, selected) {
  const input = fs.openSync(name, flags);
  try {
    const opened = fs.fstatSync(input, { bigint: true });
    if (!opened.isFile() || opened.ino !== selected.ino) changed();
    if (!same(opened, selected)) {
      // Windows can number the device differently for a path and a handle.
      // Match a second checked handle, as well as the selected path identity.
      if (process.platform !== "win32" || !same(stat(name), selected)) changed();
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
function copyDirectory(name, output, selected, root = false) {
  const parent = process.cwd();
  const parentIdentity = stat(".");
  process.chdir(name);
  // A rename or link replacement cannot redirect reads: cwd is now pinned,
  // and we check its identity before reading any children.
  directory(selected);
  fs.mkdirSync(output, { mode: 0o700 });
  for (const child of fs.readdirSync(".")) {
    if (child.toLowerCase() === ".git") {
      if (root) continue;
      throw new Error("The patch cannot export nested Git repositories.");
    }
    const entry = stat(child);
    const target = path.join(output, child);
    if (entry.isDirectory()) copyDirectory(child, target, entry);
    else if (entry.isSymbolicLink()) fs.symlinkSync(fs.readlinkSync(child), target);
    else if (entry.isFile()) copyFile(child, target, entry);
    else throw new Error("Unsupported candidate file: " + child);
  }
  fs.chmodSync(output, Number(stat(".").mode & 0o777n));
  process.chdir(parent);
  directory(parentIdentity);
}
copyDirectory(source, destination, { dev: BigInt(device), ino: BigInt(inode) }, true);
`;
