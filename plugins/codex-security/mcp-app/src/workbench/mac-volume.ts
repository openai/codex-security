import { isArray } from "../record.ts";
import { execFileSync } from "node:child_process";

type Volume = { uuid: string; created: number };

// Foundation resolves the containing volume for each path, including APFS
// firmlinks. Keep paths out of the program and query all three in one process.
const readVolumes = `
ObjC.import("Foundation");
function run(paths) {
  var uuid = $.NSURLVolumeUUIDStringKey;
  var date = $.NSURLVolumeCreationDateKey;
  return JSON.stringify(paths.map(function (path) {
    var url = $.NSURL.fileURLWithPath($(path));
    var values = url.resourceValuesForKeysError($([uuid, date]), null);
    return [ObjC.unwrap(values.objectForKey(uuid)), values.objectForKey(date).timeIntervalSince1970];
  }));
}`;

export function macVolumes(paths: string[]): Volume[] | undefined {
  if (process.platform !== "darwin") return;
  try {
    const result: unknown = JSON.parse(
      execFileSync(
        "/usr/bin/osascript",
        ["-l", "JavaScript", "-e", readVolumes, ...paths],
        {
          encoding: "utf8",
          cwd: "/",
          env: {},
          stdio: ["ignore", "pipe", "ignore"],
        },
      ),
    );
    if (!isArray(result) || result.length !== paths.length) return;
    const volumes: Volume[] = [];
    for (const volume of result) {
      if (!isArray(volume)) return;
      const [id, created] = volume;
      if (typeof id !== "string" || typeof created !== "number") return;
      const uuid = id.replaceAll("-", "").toLowerCase();
      if (
        !/^[a-f0-9]{32}$/u.test(uuid) ||
        /^0+$/u.test(uuid) ||
        !Number.isFinite(created) ||
        created <= 0
      )
        return;
      volumes.push({ uuid, created });
    }
    return volumes;
  } catch {
    // A filesystem without persistent volume metadata keeps its device binding.
    return;
  }
}
