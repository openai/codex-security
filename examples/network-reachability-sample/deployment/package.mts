import { resolve } from "node:path";
import { packageSources } from "../../package-sources.mts";
if (process.argv.length !== 3)
  throw new Error("usage: node deployment/package.mts OUTPUT_DIR");
for (const name of ["gateway", "worker"]) {
  console.log(
    packageSources(
      process.argv[2]!,
      name,
      resolve(import.meta.dirname, "../app"),
      [name + ".mts", "http.mts"],
    ),
  );
}
