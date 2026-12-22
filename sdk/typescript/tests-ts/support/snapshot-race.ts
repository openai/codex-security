// Swap the selected entry in the snapshot child immediately before opening
// it, without racing a background loop or changing the test runner's cwd.
import fs from "node:fs";
import { join } from "node:path";

const source = process.argv[2];
const [kind, outside] = process.argv.slice(-2);
if (!outside) throw new Error("Missing snapshot race fixture.");

const chdir = process.chdir.bind(process);
process.chdir = (name) => {
  if (
    (kind === "root" && name === source) ||
    (kind === "directory" && name === "nested")
  ) {
    fs.renameSync(name, name + "-original");
    fs.symlinkSync(
      outside,
      name,
      process.platform === "win32" ? "junction" : "dir",
    );
  }
  chdir(name);
};
const open = fs.openSync;
fs.openSync = (name, ...args) => {
  if (kind === "file" && name === "target.txt") {
    fs.renameSync(name, name + "-original");
    fs.symlinkSync(join(outside, "target.txt"), name, "file");
  }
  const fd = open(name, ...args);
  if (kind === "write" && name === "target.txt")
    fs.appendFileSync(name, "surviving solver write\n");
  return fd;
};
