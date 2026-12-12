import { mkdirSync, readdirSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { parseJson, stringifyJson } from "../helpers/json";
import { openScanReadRoot } from "../scan-read-root";

const retained = ".codex-security-resume";
const replaced =
  "Cannot resume: the original Windows output directory was replaced.";

type Identity = { dev: bigint; ino: bigint };
export type ResumeRegistration = {
  scanId: string;
  repository: string;
  original: Identity;
};

function identity({ dev, ino }: Identity) {
  if (!ino)
    throw new Error("The resume directory has no stable file identity.");
  return [BigInt.asUintN(64, dev), BigInt.asUintN(64, ino)];
}

function directoryIdentity(path: string) {
  const root = openScanReadRoot(path);
  try {
    return identity(root.verify());
  } finally {
    root.close();
  }
}

function outputIdentity(dir: string) {
  const root = openScanReadRoot(dir);
  try {
    const child = directoryIdentity(join(dir, retained));
    return [...identity(root.verify()), ...child];
  } finally {
    root.close();
  }
}

// Legacy registrations store native IDs as JSON integers. Keep the complete
// decimal spelling even when an ID cannot be represented by a JS number.
function matches(saved: unknown, actual: bigint[]) {
  const ids = typeof saved === "string" ? parseJson(saved) : null;
  return (
    Array.isArray(ids) &&
    ids.length === actual.length &&
    ids.every(
      (id, index) =>
        (typeof id === "bigint" || Number.isSafeInteger(id)) &&
        BigInt(id) === actual[index],
    )
  );
}

export function verifyResumeIdentity(
  scan: Record<string, unknown>,
  repository: string,
  dir: string,
) {
  if (
    scan.windows_resume_target_identity != null &&
    !matches(scan.windows_resume_target_identity, directoryIdentity(repository))
  )
    throw new Error(
      "Cannot resume: the original checkout is missing or was replaced.",
    );
  if (scan.windows_resume_output_identity != null) {
    try {
      if (!matches(scan.windows_resume_output_identity, outputIdentity(dir)))
        throw new Error(replaced);
    } catch (error) {
      throw new Error(replaced, { cause: error });
    }
  } else if (!readdirSync(dir).some((name) => name !== retained)) {
    throw new Error(
      "Cannot resume this empty Windows output because its original directory identity was not saved. Start a new scan with 'codex-security scans rerun " +
        scan.id +
        "'.",
    );
  }
}

// Retain an independent directory identity before the first checkpoint.
// Remove only the child created here if registration fails to commit.
export function registerResumeIdentity(
  db: DatabaseSync,
  dir: string,
  { scanId, repository, original }: ResumeRegistration,
) {
  const target = stringifyJson(identity(original), 0);
  const root = openScanReadRoot(dir);
  const child = join(dir, retained);
  let output: string | undefined;
  const rollback = () => {
    if (output && matches(output, outputIdentity(dir))) rmdirSync(child);
  };
  try {
    if (!matches(target, directoryIdentity(repository)))
      throw new Error(
        "The selected scan target changed while the scan was starting. Try again.",
      );
    root.verify();
    mkdirSync(child, { mode: 0o700 });
    output = stringifyJson(outputIdentity(dir), 0);
    root.verify();
    db.prepare(
      "UPDATE scans SET windows_resume_output_identity=?,windows_resume_target_identity=? WHERE id=?",
    ).run(output, target, scanId);
    verifyResumeIdentity(
      {
        windows_resume_output_identity: output,
        windows_resume_target_identity: target,
      },
      repository,
      dir,
    );
    return rollback;
  } catch (error) {
    rollback();
    throw error;
  } finally {
    root.close();
  }
}
