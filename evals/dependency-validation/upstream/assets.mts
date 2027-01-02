/** Cache verified public archives and materialize one eval checkout offline. */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, createWriteStream, readFileSync } from "node:fs";
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import { dirname, join, posix } from "node:path";
import { pipeline } from "node:stream/promises";
import pins from "./assets.json" with { type: "json" };
import lock from "./fixtures/mime-receiver/artifacts.json" with { type: "json" };

const assets = new Map(Object.entries(pins));
const packages = new Map(
  lock.artifacts.map((a) => [a.name.split("/").at(-1) + "-" + a.version, a]),
);

type Source = { repository: string; revision: string };
type Stage = { destination: string } & (
  | { kind: "json"; value: unknown }
  | ({ kind: "git"; source: string } & Source)
  | ({ kind: "src" } & Source)
  | { kind: "fixture"; source: string }
  | { kind: "npm"; archive: string; member: string }
);

async function digest(path: string, algorithm = "sha256") {
  const hash = createHash(algorithm);
  for await (const bytes of createReadStream(path)) hash.update(bytes);
  return hash.digest();
}

async function cached(cache: string, name: string) {
  const entry = assets.get(name);
  if (!entry) throw Error("Unpinned source: " + name);
  const path = join(cache, entry.sha256);
  if (
    !(await lstat(path).catch(() => null))?.isFile() ||
    (await digest(path)).toString("hex") !== entry.sha256
  )
    throw Error(
      "Cache is missing verified public source " +
        name +
        ". Run assets.mts fetch first.",
    );
  return path;
}

async function fetchAssets(cache: string) {
  await mkdir(cache, { recursive: true, mode: 0o700 });
  for (const [name, { sha256, url }] of assets) {
    const path = join(cache, sha256);
    if (!(await lstat(path).catch(() => null))) {
      const tmp = await mkdtemp(join(cache, "download-"));
      try {
        const downloaded = join(tmp, "archive");
        const response = await fetch(url, {
          signal: AbortSignal.timeout(120_000),
        });
        if (!response.ok || !response.body)
          throw Error(
            "Download failed for " + name + ": HTTP " + response.status,
          );
        await pipeline(
          response.body,
          createWriteStream(downloaded, { flags: "wx", mode: 0o600 }),
        );
        if ((await digest(downloaded)).toString("hex") !== sha256)
          throw Error("Unexpected bytes for " + name);
        await rename(downloaded, path);
      } finally {
        await rm(tmp, { recursive: true, force: true });
      }
    } else await cached(cache, name);
    console.log(name);
  }
}

function tar(...args: string[]) {
  return execFileSync("tar", args, {
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, TAR_OPTIONS: "", LC_ALL: "C" },
  });
}

function relativeParts(name: string) {
  const parts = name.split("/");
  if (
    parts.some(
      (part) => !part || part === "." || part === ".." || /[\\:]/.test(part),
    )
  )
    throw Error("Unsafe staged path: " + name);
  return parts;
}

async function extractSource(archive: string, destination: string) {
  // Only unpack digest-verified Git snapshots. Preflight link targets and
  // reject devices and hard links before letting tar write to a fresh tree.
  const names = tar("-tzf", archive).toString().trimEnd().split("\n");
  const listing = tar("-tvzf", archive).toString().trimEnd().split("\n");
  if (listing.length !== names.length) throw Error("Invalid tar listing");
  for (const [i, entry] of listing.entries()) {
    const name = names[i];
    if (
      /^(?:\/|[A-Za-z]:)/u.test(name) ||
      name.split("/").includes("..") ||
      !/^[-dl]/u.test(entry)
    )
      throw Error("Unsafe archive entry: " + name);
    if (entry.startsWith("l")) {
      const target = entry.split(" -> ")[1];
      if (
        !target ||
        posix.isAbsolute(target) ||
        target.includes("\\") ||
        !posix
          .join(posix.dirname(name), target)
          .startsWith(name.split("/")[0] + "/")
      )
        throw Error("Unsafe archive link: " + name);
    }
  }
  await mkdir(destination, { mode: 0o700 });
  tar(
    "-xzf",
    archive,
    "--no-same-owner",
    "--no-same-permissions",
    "-C",
    destination,
  );
  const roots = await readdir(destination, { withFileTypes: true });
  if (roots.length !== 1 || !roots[0].isDirectory())
    throw Error("Expected one upstream source directory");
  return join(destination, roots[0].name);
}

export async function materialize(
  cache: string,
  destination: string,
  scenario: Source & { stage: Stage[] },
) {
  const source = await cached(
    cache,
    scenario.repository + "@" + scenario.revision,
  );
  const checkout = await extractSource(source, destination);
  const dirs = new Set<string>();
  const verified = new Map<string, string>();
  for (const file of scenario.stage) {
    const parts = relativeParts(file.destination);
    if (parts.length < 2)
      throw Error("Unsafe staged path: " + file.destination);
    const top = parts[0];
    if (!dirs.has(top)) {
      // A checked-out symlink cannot redirect a staged file.
      await mkdir(join(checkout, top));
      dirs.add(top);
    }
    const dest = join(checkout, ...parts);
    await mkdir(dirname(dest), { recursive: true });
    let content: string | Buffer;
    switch (file.kind) {
      case "json":
        content = JSON.stringify(file.value, null, 2) + "\n";
        break;
      case "git":
        content = await readFile(
          await cached(
            cache,
            file.repository + "@" + file.revision + ":" + file.source,
          ),
        );
        break;
      case "src": {
        const archive = await cached(
          cache,
          file.repository + "@" + file.revision,
        );
        const temp = await mkdtemp(join(destination, "dependency-"));
        try {
          const root = await extractSource(archive, join(temp, "tree"));
          const src = join(root, "src");
          if (!(await lstat(src)).isDirectory())
            throw Error("Expected an upstream src directory");
          await rename(src, dest);
        } finally {
          await rm(temp, { recursive: true, force: true });
        }
        continue;
      }
      case "fixture":
        content = await readFile(
          join(import.meta.dirname, ...relativeParts(file.source)),
        );
        break;
      case "npm": {
        const info = packages.get(file.archive);
        const member = info?.files.find((f) => f.path === file.member);
        if (!info || !member)
          throw Error("Unpinned npm member: " + file.member);
        const key = info.name + "@" + info.version;
        let archive = verified.get(key);
        if (!archive) {
          archive = await cached(cache, key);
          if (assets.get(key)?.sha256 !== info.archiveSha256)
            throw Error("Archive pin differs from public lock for " + key);
          const integrity = (await digest(archive, "sha512")).toString(
            "base64",
          );
          if ("sha512-" + integrity !== info.integrity)
            throw Error("Public npm integrity mismatch for " + key);
          verified.set(key, archive);
        }
        const path = "package/" + member.path;
        if (!tar("-tvzf", archive, path).toString().startsWith("-"))
          throw Error("Expected a regular file at " + path);
        content = tar("-xOzf", archive, path);
        if (
          createHash("sha256").update(content).digest("hex") !== member.sha256
        )
          throw Error("Unexpected contents for " + key + "/" + member.path);
        break;
      }
      default:
        throw Error("Unknown snapshot source");
    }
    await writeFile(dest, content, { flag: "wx" });
  }
  return checkout;
}

if (import.meta.main ?? import.meta.filename === process.argv[1]) {
  const [command, cache, destination, ...rest] = process.argv.slice(2);
  if (command === "fetch" && cache && !destination) await fetchAssets(cache);
  else if (command === "materialize" && cache && destination && !rest.length)
    console.log(
      await materialize(
        cache,
        destination,
        JSON.parse(readFileSync(0, "utf8")),
      ),
    );
  else
    throw Error(
      "Usage: node assets.mts fetch CACHE | materialize CACHE DESTINATION",
    );
}
