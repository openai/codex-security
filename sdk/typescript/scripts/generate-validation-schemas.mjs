import { writeFile } from "node:fs/promises";
import { z } from "zod";
import { stackPacketJsonSchema } from "../dist/exploitability/analyzers/stacks/packet.js";
import { checkReportSchema } from "../dist/exploitability/report/schema.js";

const report = z.toJSONSchema(checkReportSchema, { reused: "ref" });
const schemas = {
  "dependency-stack-inputs-v2.schema.json": stackPacketJsonSchema(),
  "validation-report.schema.json": report,
  // Keep the original file available to consumers that read it by path.
  "exploitability-report.schema.json": report,
};
for (const [filename, schema] of Object.entries(schemas)) {
  await writeFile(
    new URL("../schemas/" + filename, import.meta.url),
    JSON.stringify(schema, null, 2) + "\n",
  );
}
