import { randomBytes } from "node:crypto";
import { constants, type BigIntStats } from "node:fs";
import {
  link,
  lstat,
  mkdir,
  open,
  readlink,
  realpath,
  rename,
  rmdir,
  stat,
  unlink,
  type FileHandle,
} from "node:fs/promises";
import { basename, dirname, join, relative, resolve } from "node:path";
import type { ArtifactExportArguments } from "./artifact-export.js";
import { contractHelper } from "./bundled-plugin.js";
import { CodexSecurityError } from "./errors.js";
import { pathAncestors, relativePathIsOutside } from "./targets.js";

const metadata = { bigint: true } as const;
const needsExclusiveRename = new Set([
  "EPERM",
  "ENOTSUP",
  "EOPNOTSUPP",
  "ENOSYS",
  "EXDEV",
  "EMLINK",
]);
const directoryFlags =
  constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const descriptorPath = (file: FileHandle) => `/proc/self/fd/${file.fd}`;

type Identity = Pick<BigIntStats, "dev" | "ino">;

function same(a: Identity, b?: BigIntStats) {
  return a.dev === b?.dev && a.ino === b.ino;
}

function missing(error: NodeJS.ErrnoException) {
  if (error.code !== "ENOENT") throw error;
  return undefined;
}

export async function checkTemplateOutput(template: string, output: string) {
  const target = await stat(output, metadata).catch(missing);
  if (target && same(target, await stat(template, metadata).catch(missing)))
    throw new CodexSecurityError(
      "AVIT export output cannot overwrite the reusable template",
    );
}

function exists(output: string) {
  return new CodexSecurityError(
    `${output} already exists. Use --output FILE to choose or replace a file.`,
  );
}

// Linux pins lookup to a held directory. Other platforms repeat the
// canonical-path and directory-identity checks before publishing.
async function bindDirectory(
  path: string,
  canonical: string,
  expected: BigIntStats,
  context: string,
) {
  const dir =
    process.platform === "win32" ? undefined : await open(path, directoryFlags);
  const descriptor =
    process.platform === "linux" && dir ? descriptorPath(dir) : undefined;
  async function verify() {
    const current = await lstat(canonical, metadata);
    if (
      !current.isDirectory() ||
      !same(expected, current) ||
      (dir && !same(expected, await dir.stat(metadata))) ||
      !(await realpath(canonical, { encoding: "buffer" })).equals(
        Buffer.from(canonical),
      ) ||
      (descriptor &&
        !(await readlink(descriptor, { encoding: "buffer" })).equals(
          Buffer.from(canonical),
        ))
    )
      throw new CodexSecurityError(
        `${context}: changed while it was being opened`,
      );
  }
  try {
    await verify();
    return { path: descriptor ?? canonical, verify, close: () => dir?.close() };
  } catch (error) {
    await dir?.close();
    throw error;
  }
}

// A filesystem without hard links still provides exclusive file creation.
// Publish the admitted bytes directly without reopening the staged path.
async function writeExclusive(
  path: string,
  output: string,
  bytes: Buffer,
  signal?: AbortSignal,
) {
  const file = await open(path, "wx", 0o600).catch(
    (error: NodeJS.ErrnoException) => {
      if (error.code === "EEXIST") throw exists(output);
      throw error;
    },
  );
  try {
    await file.writeFile(bytes, { signal });
    await file.sync();
  } catch (error) {
    if (
      same(
        await file.stat(metadata),
        await lstat(path, metadata).catch(missing),
      )
    )
      await unlink(path);
    throw error;
  } finally {
    await file.close();
  }
}

export async function writeExportFile(
  {
    scanDir,
    format,
    output,
    noClobber,
    expectedManifestDigest,
    avitTemplate,
    signal,
  }: ArtifactExportArguments,
  localName: string,
  bytes: Buffer,
  scanIdentity: Identity,
  unsealedModel = false,
): Promise<void> {
  const scan = resolve(scanDir);
  const path = resolve(output);
  const local = relative(scan, path);
  const inside = !relativePathIsOutside(local);
  if (inside && local !== join("exports", localName))
    throw new CodexSecurityError(
      `${format.toUpperCase()} output path cannot overwrite a scan artifact`,
    );
  const name = basename(path);
  if (!name || name.includes("\0"))
    throw new CodexSecurityError(
      "external output path: expected a safe file name",
    );
  const label = inside ? local : name;
  const base = inside ? scan : dirname(path);
  async function verifyScan() {
    signal?.throwIfAborted();
    const info = await lstat(scan, metadata);
    if (
      !info.isDirectory() ||
      !same(scanIdentity, info) ||
      !(await realpath(scan, { encoding: "buffer" })).equals(Buffer.from(scan))
    )
      throw new CodexSecurityError(
        "Scan directory changed during artifact export.",
      );
    return info;
  }
  const scanInfo = await verifyScan();
  if (!inside) {
    // Case-folded paths and bind mounts can alias the scan without sharing
    // its spelling. Reject ambiguous locations before creating anything.
    for (const ancestor of pathAncestors(base))
      if (same(scanInfo, await stat(ancestor, metadata).catch(missing))) {
        throw new CodexSecurityError(
          "The export output path cannot overwrite a scan artifact.",
        );
      }
  }
  const expected = inside ? scanInfo : await lstat(base, metadata);
  const context = inside ? "scan directory" : "export output directory";
  if (!expected.isDirectory())
    throw new CodexSecurityError(
      `${context}: expected an existing non-symlink directory`,
    );
  if (
    !inside &&
    !(await realpath(base, { encoding: "buffer" })).equals(Buffer.from(base))
  )
    throw new CodexSecurityError(
      `${context}: expected a canonical non-symlink directory`,
    );
  const root = await bindDirectory(base, base, expected, context);
  let parent = root;
  try {
    if (inside) {
      const exports = join(root.path, "exports");
      try {
        const created = await mkdir(exports, { mode: 0o700 }).then(
          () => true,
          (error: NodeJS.ErrnoException) => {
            if (error.code !== "EEXIST") throw error;
            return false;
          },
        );
        if (
          created &&
          format === "md" &&
          ((await lstat(exports)).mode & 0o700) !== 0o700
        ) {
          await rmdir(exports);
          throw new CodexSecurityError(
            "exports: process umask prevents owner access to the new directory",
          );
        }
        parent = await bindDirectory(
          exports,
          dirname(path),
          await lstat(exports, metadata),
          label,
        );
      } catch (cause) {
        if (cause instanceof CodexSecurityError) throw cause;
        throw new CodexSecurityError(
          `${label}: expected a path inside the scan directory`,
          { cause },
        );
      }
    }
    const destination = join(parent.path, name);
    const existing = await lstat(destination, metadata).catch(missing);
    if (inside) {
      const helper = await contractHelper();
      if (
        await helper.isSealedExport(
          scan,
          local,
          existing,
          signal,
          unsealedModel,
        )
      )
        throw new CodexSecurityError(
          `${format.toUpperCase()} output path cannot overwrite a sealed scan artifact`,
        );
    }
    if (existing && noClobber) throw exists(output);
    if (existing && !existing.isFile())
      throw new CodexSecurityError(
        `${label}: expected a regular non-symlink file`,
      );
    signal?.throwIfAborted();

    const stage = join(parent.path, `.${randomBytes(16).toString("hex")}.tmp`);
    const file = await open(stage, "wx", 0o600);
    try {
      if (format === "md") await file.chmod(0o600);
      await file.writeFile(bytes, { signal });
      await file.sync();
      if (avitTemplate) await checkTemplateOutput(avitTemplate, destination);
      await verifyScan();
      await parent.verify();
      if (!noClobber) {
        const current = await lstat(destination, metadata).catch(missing);
        if (current && !same(current, existing))
          throw new CodexSecurityError(
            `${label}: changed while it was being opened`,
          );
      }
      const staged = await file.stat(metadata);
      const named = await lstat(stage, metadata);
      if (!same(staged, named) || staged.ctimeNs !== named.ctimeNs)
        throw new CodexSecurityError(
          `${label}: staged file changed before publication`,
        );
      signal?.throwIfAborted();
      if (noClobber) {
        try {
          await link(stage, destination);
        } catch (error) {
          const code = (error as NodeJS.ErrnoException).code;
          if (code === "EEXIST") throw exists(output);
          if (code && needsExclusiveRename.has(code)) {
            await verifyScan();
            // Never retry a saved export after an exclusive publication failure.
            if (expectedManifestDigest !== undefined)
              throw new CodexSecurityError(
                `Exclusive write failed on this filesystem (${code}). Retrying could export a different version of the saved scan. Choose another output directory.`,
                { cause: error },
              );
            await parent.verify();
            return await writeExclusive(destination, output, bytes, signal);
          }
          throw error;
        }
        const published = await file.stat(metadata);
        if (
          staged.size !== published.size ||
          staged.mtimeNs !== published.mtimeNs
        )
          throw new CodexSecurityError(
            `${label}: staged contents changed during publication`,
          );
      } else await rename(stage, destination);
    } finally {
      try {
        if (
          same(
            await file.stat(metadata),
            await lstat(stage, metadata).catch(missing),
          )
        )
          await unlink(stage);
      } finally {
        await file.close();
      }
    }
  } finally {
    try {
      if (parent !== root) await parent.close();
    } finally {
      await root.close();
    }
  }
}
