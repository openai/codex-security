import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { packageSources } from "../../../package-sources.mts";
const root = resolve(import.meta.dirname, "../..");
export function packageHandlers(output: string) {
  return [
    packageSources(output, "order", root, [
      "app/data.mts",
      "app/reports.mts",
      "app/server.mts",
      "app/lambda_handler.mts",
    ]),
    packageSources(
      output,
      "billing",
      join(root, "deployment/services/billing"),
      ["service.mts"],
    ),
    packageSources(
      output,
      "analytics",
      join(root, "deployment/services/analytics"),
      ["worker.mts"],
    ),
  ];
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length !== 3)
    throw new Error("usage: node deployment/aws/package.mts OUTPUT_DIR");
  for (const file of packageHandlers(process.argv[2]!)) console.log(file);
}
