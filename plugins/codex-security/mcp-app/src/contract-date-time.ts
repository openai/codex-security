import { regexes } from "zod/v4/core";

const timestamp = new RegExp(regexes.datetime({ offset: true }), "i");

export function isRfc3339(value: string): boolean {
  return !value.startsWith("0000") && timestamp.test(value);
}

/** Python's timestamp parser carries excess offset minutes into the hour. */
export function isTrackingDateTime(value: string): boolean {
  if (isRfc3339(value)) return true;
  const offset = /([+-])(\d{2}):(\d{2})$/u.exec(value);
  if (offset === null || Number(offset[3]) < 60) return false;
  const minutes = Number(offset[2]) * 60 + Number(offset[3]);
  if (minutes >= 24 * 60) return false;
  const normalized = `${offset[1]}${String(Math.floor(minutes / 60)).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;
  return isRfc3339(value.slice(0, -6) + normalized);
}
