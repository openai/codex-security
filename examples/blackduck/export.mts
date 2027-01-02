/** Export a complete existing Black Duck SCA BOM-6 collection. */
import { hash } from "node:crypto";

const mediaType = "application/vnd.blackducksoftware.bill-of-materials-6+json";

function uuid(value: string) {
  if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/iu.test(value))
    throw new Error("Expected a Black Duck project or version UUID");
  return value.toLowerCase();
}

function rowDigest(row: unknown) {
  const text = JSON.stringify(row, (_, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(
          Object.entries(value).sort(([a], [b]) =>
            a < b ? -1 : a > b ? 1 : 0,
          ),
        )
      : value,
  );
  return hash("sha256", text);
}

export async function exportBom(
  env: NodeJS.ProcessEnv,
  send: (url: string, options: RequestInit) => Promise<Response> = fetch,
) {
  const base = env["BLACKDUCK_URL"] ?? "";
  const parsed = URL.parse(base);
  if (
    !parsed ||
    !/^https:\/\/[^/?#@]+(?:\/[^?#]*)?$/iu.test(base) ||
    /[\\\p{Cc}\u2028\u2029]/u.test(base)
  )
    throw new Error("Use your trusted HTTPS Black Duck URL");
  const { origin, pathname } = parsed;
  const project = uuid(env["BLACKDUCK_PROJECT_ID"] ?? "");
  const version = uuid(env["BLACKDUCK_VERSION_ID"] ?? "");
  const collection =
    project + "/versions/" + version + "/vulnerable-bom-components";
  const api = origin + pathname.replace(/\/+$/u, "") + "/api/";
  const href = api + "projects/" + collection;
  const token = env["BLACKDUCK_TOKEN"];
  if (!token) throw new Error("Set a read-only BLACKDUCK_TOKEN");
  const auth = await send(api + "tokens/authenticate", {
    method: "POST",
    redirect: "error",
    headers: {
      Authorization: "token " + token,
      Accept: "application/vnd.blackducksoftware.user-4+json",
    },
  });
  if (!auth.ok)
    throw new Error("Black Duck authentication failed: HTTP " + auth.status);
  const { bearerToken } = await auth.json();
  if (!bearerToken || typeof bearerToken !== "string")
    throw new Error("Missing Black Duck bearer token");

  const items: unknown[] = [];
  const seen = new Set<string>();
  let totalCount: number | undefined;
  for (;;) {
    const offset = items.length;
    const response = await send(href + "?offset=" + offset + "&limit=250", {
      redirect: "error",
      headers: { Accept: mediaType, Authorization: "Bearer " + bearerToken },
    });
    if (response.status !== 200)
      throw new Error("Black Duck returned HTTP " + response.status);
    if (
      response.headers
        .get("Content-Type")
        ?.split(";")[0]
        ?.trim()
        .toLowerCase() !== mediaType
    )
      throw new Error("Expected a BOM-6 response");
    const page = await response.json();
    const source = new URL(page._meta.href);
    const location = source.origin + source.pathname;
    if (
      source.username ||
      source.password ||
      source.hash ||
      (location !== href && location !== api + "project/" + collection)
    )
      throw new Error("Page identifies a different Black Duck collection");
    const offsets = source.searchParams.getAll("offset");
    if (
      offsets.length &&
      (offsets.length !== 1 || offsets[0] !== String(offset))
    )
      throw new Error("Page identifies a different or ambiguous offset");
    const { items: batch, totalCount: declared } = page;
    if (
      !Array.isArray(batch) ||
      !Number.isSafeInteger(declared) ||
      declared < 0
    )
      throw new Error("Invalid Black Duck collection");
    if (totalCount !== undefined && totalCount !== declared)
      throw new Error("Collection changed, retry the export");
    totalCount = declared;
    for (const row of batch) {
      const digest = rowDigest(row);
      if (seen.has(digest)) throw new Error("Repeated row, retry the export");
      seen.add(digest);
      items.push(row);
    }
    if (items.length === declared) {
      if (
        page._meta.links?.some((link: { rel: string }) => link.rel === "next")
      )
        throw new Error("Final page has a next link, retry the export");
      return { _meta: { href }, totalCount, items };
    }
    if (!batch.length || items.length > declared)
      throw new Error("Incomplete or inconsistent Black Duck collection");
  }
}

if (import.meta.main ?? import.meta.filename === process.argv[1]) {
  console.log(JSON.stringify(await exportBom(process.env)));
}
