import { createHash, hash } from "node:crypto";
import type { JsonObject } from "../config.js";
import { dependencyRecordHash } from "./attempt-store.js";
import { readReceiptPayload } from "./evidence.js";
import {
  allowsDependencyTools,
  failedMcpResult,
  investigationServer,
  type DependencyEvidenceRecord,
} from "./evidence-sources.js";
import {
  dependencyGraphEvidenceDocument,
  dependencyGraphEvidenceFormat,
} from "./graph-evidence.js";
import { asRecord, isRecord } from "../record.js";
import { parseJson } from "../value.js";

// An external tool can advertise an unbounded chain of resources. These limits
// apply to the host's automatic follow-up reads, independently of model context.
const maxReads = 32;
const maxBytes = 32 * 1024 * 1024;
const budgetMessage =
  "Linked MCP evidence exceeded the automatic capture budget. Coverage is incomplete.";
const invalidMessage =
  "A linked MCP resource did not match its advertised URI, size or digest. Coverage is incomplete.";
const descriptorMessage =
  "A graph evidence reference or its returned document was invalid. Coverage is incomplete.";
const truncatedMessage =
  "A selected MCP source reported truncated linked evidence. Coverage is incomplete.";
const readMessage =
  "A selected MCP source could not return a linked resource. Coverage is incomplete.";

export interface LinkedDependencyEvidence extends DependencyEvidenceRecord {
  linkedFrom: string;
  contentSha256: string[];
  originThreadId?: string;
  originCallId?: string;
}

interface ResourceInvocation {
  threadId: string;
  callId: string;
}

type Link = Record<string, unknown> & { uri: string };
function isLink(value: unknown): value is Link {
  return (
    isRecord(value) &&
    value["type"] === "resource_link" &&
    typeof value["uri"] === "string" &&
    value["uri"].length > 0 &&
    typeof value["name"] === "string"
  );
}

function jsonObject(text: string) {
  return asRecord(parseJson(() => text));
}

function truncated(value: Record<string, unknown>) {
  return (
    value["truncated"] === true ||
    asRecord(value["_meta"])?.["truncated"] === true
  );
}

type Integrity = { sha256?: string; size?: number };
type Interpretation = "plain" | "json" | "graph";
interface Advertisement {
  resource: QueuedResource;
  interpretation: Interpretation;
  children: Set<Advertisement>;
  published?: string;
}

interface QueuedResource {
  uri: string;
  advertisements: Map<Interpretation, Advertisement>;
  integrity: Integrity;
  // Undefined until read. Null after a failed read or a conflicting advertisement.
  receipt?: Omit<LinkedDependencyEvidence, "sha256" | "linkedFrom"> | null;
}

// The first advertisement that authorized each link. Null denotes the originating call.
type LinkParents = Map<Advertisement, Advertisement | null>;

function reachableLinks(paths: LinkParents, skip?: Advertisement): LinkParents {
  const allowed = (link: Advertisement) =>
    link !== skip && paths.has(link) && link.resource.receipt !== null;
  const parents: LinkParents = new Map();
  for (const [link, parent] of paths)
    if (!parent && allowed(link)) parents.set(link, null);
  for (const link of parents.keys()) {
    for (const child of link.children)
      if (!parents.has(child) && allowed(child)) parents.set(child, link);
  }
  return parents;
}

function publicationPlan(plan: LinkParents) {
  const resourceCount = (links: LinkParents) =>
    new Set(Array.from(links.keys(), (link) => link.resource)).size;
  const resources = resourceCount(plan);
  // Keep a second MIME hint only when its path is required to reach a child.
  for (const link of [...plan.keys()].reverse()) {
    if (plan.size === resources) break;
    if (link.resource.advertisements.size === 1) continue;
    const candidate = reachableLinks(plan, link);
    if (resourceCount(candidate) === resources) plan = candidate;
  }
  return plan;
}

function jsonMime(mime: unknown) {
  return (
    typeof mime === "string" &&
    /^application\/(?:json|[\w.+-]+\+json)(?:\s*;|$)/iu.test(mime)
  );
}

function validGraph(response: Record<string, unknown>) {
  const parts = response["contents"];
  return (
    Array.isArray(parts) &&
    parts.length === 1 &&
    isRecord(parts[0]) &&
    typeof parts[0]["text"] === "string" &&
    dependencyGraphEvidenceDocument.safeParse(jsonObject(parts[0]["text"]))
      .success
  );
}

// Merge all constraints on the same bytes, rejecting conflicting advertisements.
function mergeIntegrity(expected: Integrity, fields: Record<string, unknown>) {
  for (const metadata of [fields, fields["_meta"]]) {
    if (!isRecord(metadata)) continue;
    const sha = metadata["sha256"];
    if (sha !== undefined) {
      if (typeof sha !== "string" || !/^[a-f0-9]{64}$/iu.test(sha))
        return false;
      const digest = sha.toLowerCase();
      if (expected.sha256 !== undefined && expected.sha256 !== digest)
        return false;
      expected.sha256 = digest;
    }
    const size = metadata["size"];
    if (size !== undefined) {
      if (
        typeof size !== "number" ||
        !Number.isSafeInteger(size) ||
        size < 0 ||
        (expected.size !== undefined && expected.size !== size)
      )
        return false;
      expected.size = size;
    }
  }
  return true;
}

function bytesOf(part: Record<string, unknown>) {
  const { text, blob } = part;
  if (typeof text === "string" && blob === undefined) return Buffer.from(text);
  if (typeof blob !== "string" || text !== undefined) return;
  const bytes = Buffer.from(blob, "base64");
  if (bytes.toString("base64") === blob) return bytes;
}

// The serialized reply (including base64 expansion) has already been charged
// against the byte budget before any part is decoded.
function verifyContents(entry: QueuedResource, parts: unknown[]) {
  const aggregate = parts.length > 1 ? createHash("sha256") : undefined;
  const digests: string[] = [];
  let size = 0;
  for (const part of parts) {
    if (!isRecord(part) || part["uri"] !== entry.uri) return;
    const bytes = bytesOf(part);
    if (!bytes) return;
    const sha256 = hash("sha256", bytes);
    if (!mergeIntegrity({ sha256, size: bytes.length }, part)) return;
    aggregate?.update(bytes);
    size += bytes.length;
    digests.push(sha256);
  }
  // Record the observed bytes so a pin arriving after the read must match too.
  const sha256 = aggregate?.digest("hex") ?? digests[0]!;
  if (mergeIntegrity(entry.integrity, { sha256, size })) return digests;
}

interface CaptureOptions {
  servers: JsonObject;
  onEvidence: (record: LinkedDependencyEvidence) => void;
  onDiagnostic: (message: string) => void;
}

type ReadResource = (server: string, uri: string) => Promise<unknown>;

/** Follow only resource links returned by authorized tools on their own MCP server.
 * Original MCP structured and JSON text responses may also advertise a checksum-pinned
 * graph evidence document. A captured JSON page can advertise the same kinds of links. */
export function createDependencyLinkedResourceCapture({
  servers,
  onEvidence,
  onDiagnostic,
}: CaptureOptions) {
  const pending = new Map<string, Promise<void>>();
  const complete = new Set<string>();

  async function follow(
    origin: DependencyEvidenceRecord,
    read: ReadResource,
    invocation?: ResourceInvocation,
  ) {
    const { server, tool, arguments: args, result } = origin;
    const settings = Object.hasOwn(servers, server)
      ? servers[server]
      : undefined;
    if (
      server === investigationServer ||
      tool === "read_mcp_resource" ||
      !allowsDependencyTools(settings, tool, "read_mcp_resource") ||
      failedMcpResult(result)
    )
      return;
    if (
      origin.sha256 !==
      dependencyRecordHash({ server, tool, arguments: args, result })
    )
      return;

    const resources = new Map<string, QueuedResource>();
    const paths: LinkParents = new Map();
    const diagnostics = new Set<string>();
    let remaining = maxBytes;
    function incomplete(message: string) {
      if (!diagnostics.has(message)) {
        diagnostics.add(message);
        onDiagnostic(message);
      }
      return null;
    }
    function add(
      link: Link,
      parent: Advertisement | null,
      interpretation: Interpretation = jsonMime(link["mimeType"])
        ? "json"
        : "plain",
    ) {
      let entry = resources.get(link.uri);
      if (!entry) {
        if (resources.size >= maxReads) return incomplete(budgetMessage);
        entry = { uri: link.uri, advertisements: new Map(), integrity: {} };
        resources.set(link.uri, entry);
      }
      let advertisement = entry.advertisements.get(interpretation);
      if (
        !mergeIntegrity(entry.integrity, link) ||
        (!advertisement &&
          interpretation === "graph" &&
          entry.receipt &&
          !validGraph(entry.receipt.result))
      )
        entry.receipt = incomplete(invalidMessage);
      if (entry.receipt === null) return;
      if (!advertisement) {
        advertisement = {
          resource: entry,
          interpretation,
          children: new Set(),
        };
        entry.advertisements.set(interpretation, advertisement);
        paths.set(advertisement, parent);
      }
      parent?.children.add(advertisement);
    }

    function advertisements(
      envelope: Record<string, unknown>,
      parent: Advertisement | null,
    ) {
      function graph(holder: unknown) {
        if (!isRecord(holder) || !Object.hasOwn(holder, "graph_evidence"))
          return;
        const ref = holder["graph_evidence"];
        if (
          !isRecord(ref) ||
          ref["format"] !== dependencyGraphEvidenceFormat ||
          typeof ref["uri"] !== "string" ||
          !ref["uri"].trim() ||
          typeof ref["sha256"] !== "string" ||
          !/^[a-f0-9]{64}$/u.test(ref["sha256"])
        )
          return incomplete(descriptorMessage);
        add({ uri: ref["uri"], sha256: ref["sha256"] }, parent, "graph");
      }
      if (parent) graph(envelope);
      graph(readReceiptPayload(envelope, null));
      if (Array.isArray(envelope["content"])) {
        for (const part of envelope["content"]) {
          if (isLink(part)) {
            add(part, parent);
          } else if (
            isRecord(part) &&
            part["type"] === "text" &&
            typeof part["text"] === "string"
          ) {
            graph(jsonObject(part["text"]));
          }
        }
      }
      if (truncated(envelope)) incomplete(truncatedMessage);
    }

    async function capture(entry: QueuedResource) {
      const { uri } = entry;
      if ((entry.integrity.size ?? 0) > remaining)
        return incomplete(budgetMessage);
      let response: unknown;
      try {
        response = await read(server, uri);
      } catch {
        return incomplete(readMessage);
      }
      if (!isRecord(response)) return incomplete(invalidMessage);
      // Charge the entire native reply, including metadata and base64 expansion.
      // Rejected reads also consume the budget. Never retain a partial receipt.
      const responseBytes = Buffer.byteLength(JSON.stringify(response));
      remaining -= responseBytes;
      if (remaining < 0) return incomplete(budgetMessage);
      if (
        failedMcpResult(response) ||
        (response["server"] !== undefined && response["server"] !== server) ||
        (response["uri"] !== undefined && response["uri"] !== uri) ||
        (invocation &&
          response["originCallId"] != null &&
          response["originCallId"] !== invocation.callId) ||
        !Array.isArray(response["contents"]) ||
        !response["contents"].length
      )
        return incomplete(invalidMessage);
      if (
        truncated(response) ||
        response["contents"].some((part) => isRecord(part) && truncated(part))
      )
        return incomplete(truncatedMessage);
      const contentSha256 = verifyContents(entry, response["contents"]);
      if (!contentSha256) return incomplete(invalidMessage);
      if (entry.advertisements.has("graph") && !validGraph(response))
        return incomplete(descriptorMessage);
      return {
        server,
        tool: "read_mcp_resource",
        arguments: { server, uri },
        result: response,
        contentSha256,
        ...(invocation && {
          originThreadId: invocation.threadId,
          originCallId: invocation.callId,
        }),
      };
    }

    // A late advertisement can authorize interpreting a cached reply as JSON.
    // Visit each interpretation once, sharing reads and integrity checks by URI.
    advertisements(result, null);
    const visited = new Set<Advertisement>();
    let active = paths;
    for (;;) {
      // A late pin can revoke queued reads. Keep skipped links available in
      // case another verified page subsequently authorizes them.
      if (diagnostics.size) active = reachableLinks(paths);
      const link = active.keys().find((candidate) => !visited.has(candidate));
      if (!link) break;
      visited.add(link);
      const { resource, interpretation } = link;
      if (resource.receipt === undefined)
        resource.receipt = await capture(resource);
      const parts = resource.receipt?.result["contents"];
      if (!Array.isArray(parts)) continue;
      for (const part of parts) {
        const mime = part["mimeType"];
        const asJson =
          mime == null ? interpretation === "json" : jsonMime(mime);
        if (!asJson && interpretation !== "graph") continue;
        const page = jsonObject(bytesOf(part)!.toString("utf8"));
        if (page) advertisements(page, link);
      }
    }
    for (const [link, parent] of publicationPlan(active)) {
      const linkedFrom = parent ? parent.published! : origin.sha256;
      const receipt = { ...link.resource.receipt!, linkedFrom };
      link.published = dependencyRecordHash(receipt);
      onEvidence({ ...receipt, sha256: link.published });
    }
    return resources.size > 0 && !diagnostics.size;
  }

  return async (
    origin: DependencyEvidenceRecord,
    read: ReadResource,
    invocation?: ResourceInvocation,
  ) => {
    // Identical tool output can advertise a URI whose bytes are scoped to a native call.
    const key = invocation
      ? JSON.stringify([origin.sha256, invocation.threadId, invocation.callId])
      : origin.sha256;
    if (complete.has(key)) return;
    const inFlight = pending.get(key);
    if (inFlight) return inFlight;
    const task = follow(origin, read, invocation).then((captured) => {
      if (captured) complete.add(key);
    });
    pending.set(key, task);
    try {
      await task;
    } finally {
      pending.delete(key);
    }
  };
}
