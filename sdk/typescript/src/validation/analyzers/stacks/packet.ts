import { digest, nonempty as text } from "../../schemas.js";
import { isUtf8 } from "node:buffer";
import { glob, lstat, readdir } from "node:fs/promises";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { z } from "zod";
import {
  frozenDependencyAdvisorySchema,
  sinkCatalogSchema,
  sourceCatalogSchema,
  validateTriggerAnalysis,
  type SinkCatalog,
  type SourceCatalog,
} from "../../advisory.js";
import {
  effectiveSinks,
  matchesSink,
  resolveSink,
  type ResolvedSink,
} from "./sinks.js";
import { endpointScopeSchema } from "../../caller-scope.js";
import { parseDependencyPackage } from "../../package.js";
import { evidenceJsonValue } from "../../evidence.js";
import {
  dependencyGitCommitSchema,
  dependencyTargetSchema,
  readDependencyTarget,
} from "../../source-identity.js";
import { nullIfMissingFile } from "../../../targets.js";
import { readRegularInputFileBytes } from "../../../prompt-files.js";
import { isWithin } from "../../../trusted-executable.js";
import { dependencyRecordHash } from "../../record-hash.js";
import { compareTimestamps } from "../../../timestamps.js";

const timestamp = z.string().regex(z.regexes.datetime({ offset: true }));
const runtimeWindowSchema = z
  .strictObject({ start: timestamp, end: timestamp })
  .refine(
    ({ start, end }) => compareTimestamps(start, end) < 0,
    "Runtime scope start must precede end.",
  );

export function selectedFrameIndex(record: unknown): number | undefined {
  if (
    Array.isArray(record) &&
    record.length === 3 &&
    record[0] === "stack" &&
    record[1] === "frames" &&
    typeof record[2] === "number"
  )
    return record[2];
}

// A frame is an observation. Its source revision, when known, describes
// running code and is independent of the checkout pinned by the host.
export const stackFrameSchema = z.strictObject({
  name: text,
  type: text.optional(),
  location: text.optional(),
  line: z.int().positive().optional(),
  binary: text.optional(),
  buildId: text.optional(),
  buildHash: text.optional(),
  offset: z
    .union([z.int().nonnegative(), z.string().regex(/^\d+$/u)])
    .optional(),
  package: z
    .strictObject({
      name: text,
      version: text.optional(),
      provenance: text.optional(),
    })
    .optional(),
  sourceRevision: dependencyGitCommitSchema.optional(),
  imageDigest: z
    .string()
    .regex(/^(?:sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$/iu)
    .optional(),
});

const labels = z.record(text, text);

export const stackObservationSchema = z.strictObject({
  frames: z
    .array(stackFrameSchema)
    .min(1)
    .describe(
      "Leaf first. Citations use the original zero-based frame positions.",
    ),
  observedAt: timestamp.optional(),
  labels: labels.optional(),
});

export const stackCaptureSchema = z
  .strictObject({
    origin: text.optional(),
    query: z
      .strictObject({
        selectors: z
          .object({ labels: labels.optional() })
          .catchall(evidenceJsonValue)
          .optional(),
        window: runtimeWindowSchema.optional(),
        coverage: z.enum(["complete", "partial", "unknown"]).optional(),
      })
      .optional(),
    stacks: z.array(stackObservationSchema),
  })
  .refine(
    (capture) => capture.stacks.length > 0 || capture.query !== undefined,
    "An empty capture must describe the query that returned no stacks.",
  );

export const stacksSchema = z.strictObject({
  format: z.literal("codex-security.stacks/v2"),
  captures: z.array(stackCaptureSchema).min(1),
});

export const stackHypothesisSchema = z.strictObject({
  package: text.trim().min(1),
  description: text.trim().min(1),
});

const hypothesisCatalog = sinkCatalogSchema
  .pick({ format: true, sinks: true })
  .extend({
    hypothesis: stackHypothesisSchema,
  });

export const stackSubjectSchema = z.union([
  z.strictObject({
    cve: sinkCatalogSchema.shape.cve,
    hypothesis: z.never().optional(),
  }),
  z.strictObject({
    hypothesis: stackHypothesisSchema,
    cve: z.never().optional(),
  }),
]);
export type StackSubject = z.infer<typeof stackSubjectSchema>;

export type StackCapture = z.infer<typeof stackCaptureSchema>;
export type StackObservation = z.infer<typeof stackObservationSchema>;
// Missing coverage on a query means unknown. Keep raw receipts unchanged.
export function searchCoverage(query: StackCapture["query"]) {
  return query === undefined ? undefined : (query.coverage ?? "unknown");
}

// Saved packets contain normalized advisories and may precede the first capture.
export const stackPacketSchema = z.strictObject({
  target: dependencyTargetSchema,
  endpointScope: endpointScopeSchema.optional(),
  inputDigest: digest,
  sources: sourceCatalogSchema,
  sinks: stackSubjectSchema.and(
    sinkCatalogSchema.omit({ cve: true }).extend({
      advisoryDetails: z.array(frozenDependencyAdvisorySchema).optional(),
    }),
  ),
  stacks: stacksSchema.extend({ captures: z.array(stackCaptureSchema) }),
});
// Keep the schema-derived packet named in emitted declarations.
export interface StackPacket extends z.infer<typeof stackPacketSchema> {}

type SinkMatch = { sinkId: string; rawIndex: number };
export type IndexedObservation = ReturnType<typeof captureEntries>[number] &
  Omit<StackCapture, "stacks"> & {
    sinkMatches: SinkMatch[];
    leads: SinkMatch[];
  };

// Observation IDs depend only on capture positions and stay stable as new captures arrive.
export function captureEntries(
  { stacks, query }: StackCapture,
  captureIndex: number,
) {
  const prefix = `captures/${captureIndex}`;
  // A capture with no results still needs an explicit assessment of its search.
  if (!stacks.length) {
    const status =
      searchCoverage(query) === "complete" ? "no_match" : "no_coverage";
    return [
      {
        id: prefix,
        captureIndex,
        stackIndex: null,
        stack: null,
        status,
      } as const,
    ];
  }
  return stacks.map((stack, stackIndex) => ({
    id: `${prefix}/stacks/${stackIndex}`,
    captureIndex,
    stackIndex,
    stack,
    status: "observed" as const,
  }));
}

export function captureObservations(
  capture: StackCapture,
  captureIndex: number,
  sinks: readonly ResolvedSink[],
  unboundSinks?: ReadonlySet<string>,
): IndexedObservation[] {
  const { stacks: _stacks, ...context } = capture;
  return captureEntries(capture, captureIndex).map((entry) => {
    const sinkMatches: SinkMatch[] = [],
      leads: SinkMatch[] = [];
    for (const [rawIndex, frame] of (entry.stack?.frames ?? []).entries()) {
      if (unboundSinks?.has(frame.name))
        leads.push({ sinkId: frame.name, rawIndex });
      for (const sink of sinks) {
        if (frame.package) {
          if (matchesSink(sink, frame.package.name, frame.name))
            sinkMatches.push({ sinkId: sink.definition.id, rawIndex });
        } else if (sink.definition.function === frame.name) {
          leads.push({ sinkId: sink.definition.id, rawIndex });
        }
      }
    }
    return { ...context, ...entry, sinkMatches, leads };
  });
}

export function indexStackPacket(packet: StackPacket) {
  const sinks = effectiveSinks(packet.sinks, packet.endpointScope?.sinks);
  const unbound = new Set(packet.endpointScope?.sinks);
  for (const sink of sinks) unbound.delete(sink.definition.function);
  const items = packet.stacks.captures.flatMap((capture, index) =>
    captureObservations(capture, index, sinks, unbound),
  );
  return {
    packet,
    items,
    sinks: new Map(sinks.map((sink) => [sink.definition.id, sink])),
  };
}
export type IndexedStackPacket = ReturnType<typeof indexStackPacket>;

export type Capture = {
  item: IndexedObservation;
  receiptId: string;
  index: IndexedStackPacket;
};

function uniqueIds(values: readonly { id: string }[], kind: string) {
  const ids = new Set<string>();
  for (const { id } of values) {
    if (ids.has(id)) throw new Error(`Duplicate ${kind} ID: ${id}.`);
    ids.add(id);
  }
}

function optionalFile(path: string) {
  return lstat(path, { bigint: true }).catch(nullIfMissingFile);
}

const reservedNames = new Set(["sources.json", "sinks.json"]);

// Both readdir and glob can decode distinct byte names to the same string.
async function checkCaptureName(path: string, directoryOnly = false) {
  const name = basename(path);
  if (!name.includes("\ufffd")) return;
  const parent = dirname(path);
  for (const raw of await readdir(parent, { encoding: "buffer" })) {
    if (isUtf8(raw) || raw.toString() !== name) continue;
    if (directoryOnly) {
      const child = Buffer.concat([Buffer.from(parent + sep), raw]);
      if (!(await lstat(child)).isDirectory()) continue;
    }
    throw new Error("Stack capture file names must be valid UTF-8.");
  }
}

async function explicitFiles(
  input: string,
  signal?: AbortSignal,
  literal = false,
) {
  const wildcard = literal ? -1 : input.search(/[?*[{]/u);
  const paths = new Set<string>();
  if (wildcard < 0) paths.add(input);
  else {
    const base = dirname(input.slice(0, wildcard) + "_");
    const root = await optionalFile(base);
    if (root?.isSymbolicLink())
      throw new Error("A stack input directory cannot be a symbolic link.");
    if (root) {
      const pattern = relative(base, input).split(sep).join("/");
      // Include each directory prefix so a name that fails to decode cannot
      // silently remove its entire subtree from the file matches.
      const directories = Array.from(pattern.matchAll(/\//gu), ({ index }) =>
        // Within {one*/foo,two/bar}, the first two prefixes are one*/ and two/.
        pattern.slice(0, index + 1).replace(/\{(?:[^{}]*,)?([^,{}]*)$/u, "$1"),
      );
      const options = { cwd: base, withFileTypes: true } as const;
      for await (const dir of glob(directories, options)) {
        signal?.throwIfAborted();
        const path = join(dir.parentPath, dir.name);
        if (dir.isDirectory() && path !== base)
          await checkCaptureName(path, true);
      }
      for await (const entry of glob(pattern, options)) {
        signal?.throwIfAborted();
        const file = join(entry.parentPath, entry.name);
        await checkCaptureName(file);
        if (!entry.isDirectory()) paths.add(file);
      }
    }
  }
  const checked = new Set<string>();
  for (const file of paths) {
    const parent = dirname(file);
    if (!checked.has(parent)) {
      if ((await optionalFile(parent))?.isSymbolicLink())
        throw new Error("A stack input directory cannot be a symbolic link.");
      checked.add(parent);
    }
    if (reservedNames.has(basename(file)))
      throw new Error(
        `${basename(file)} is not a stack capture. Select a directory to include catalogs.`,
      );
  }
  return [...paths].sort();
}

function parseJson(bytes: Buffer, name: string): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch (error) {
    throw new Error(
      `Invalid JSON in ${name}: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
}

function readDocument<T>(schema: z.ZodType<T>, bytes: Buffer, name: string): T {
  const original = parseJson(bytes, name);
  const checked = schema.safeParse(original);
  if (!checked.success)
    throw new Error(`Invalid input in ${name}: ${checked.error.message}`, {
      cause: checked.error,
    });
  return checked.data;
}

function checkEndpointScope(
  scope: StackPacket["endpointScope"],
  { sources, sinks }: Pick<StackPacket, "sources" | "sinks">,
) {
  for (const key of ["sources", "sinks"] as const) {
    const catalog = key === "sources" ? sources.sources : sinks.sinks;
    if (!catalog?.length) continue;
    for (const name of scope?.[key] ?? [])
      if (!catalog.some((endpoint) => endpoint.function === name))
        throw new Error(
          `--${key} requested ${name}, which is absent from ${key}.json.`,
        );
  }
}

type PacketOptions = StackSubject & {
  repository: string;
  signal?: AbortSignal;
  input?: string;
  endpointScope?: StackPacket["endpointScope"];
  sources?: SourceCatalog["sources"];
  sinks?: SinkCatalog["sinks"];
  advisory?: SinkCatalog["advisory"];
};

/** Read the capture documents independently of dependency endpoint catalogs. */
export async function readStackCaptures(
  input: string,
  repository: string,
  signal?: AbortSignal,
): Promise<{
  directory: string | undefined;
  captures: StackCapture[];
  paths: string[];
}> {
  signal?.throwIfAborted();
  const selected = await optionalFile(input);
  if (selected?.isSymbolicLink())
    throw new Error(
      "Stack inputs must be regular files or directories, not symbolic links.",
    );
  const directory = selected?.isDirectory() ? input : undefined;
  const paths = directory
    ? (await readdir(directory, { withFileTypes: true }))
        .filter(
          (entry) =>
            entry.name.endsWith(".json") &&
            (entry.isFile() || !reservedNames.has(entry.name)),
        )
        .map(({ name }) => join(directory, name))
        .sort()
    : await explicitFiles(input, signal, selected?.isFile());
  const captures: StackCapture[] = [];
  const localInput = isWithin(repository, input);
  for (const path of paths) {
    signal?.throwIfAborted();
    // Include only catalogs present when the directory was selected.
    if (directory && reservedNames.has(basename(path))) continue;
    // Glob expansion can introduce a parent segment after path resolution.
    if (localInput && !isWithin(repository, path))
      throw new Error(
        "A checkout stack pattern cannot select external captures.",
      );
    if (directory) await checkCaptureName(path);
    const bytes = await readRegularInputFileBytes(resolve(path), repository);
    const doc = readDocument(stacksSchema, bytes, basename(path));
    for (const capture of doc.captures) captures.push(capture);
  }
  signal?.throwIfAborted();
  if (!captures.length)
    throw new Error("No stack capture files matched the input.");
  return { directory, captures, paths };
}

async function readInputs(options: PacketOptions, subject: StackSubject) {
  const { input, repository, signal } = options;
  const sources: SourceCatalog = {
    format: "codex-security.sources/v2",
    sources: options.sources ?? [],
  };
  const sinks: StackPacket["sinks"] = {
    format: "codex-security.sinks/v2",
    ...subject,
    ...(options.sinks && { sinks: options.sinks }),
    ...(options.advisory && { advisory: options.advisory }),
  };
  const { directory, captures } = input
    ? await readStackCaptures(input, repository, signal)
    : { directory: undefined, captures: [] };
  const stacks: StackPacket["stacks"] = {
    format: "codex-security.stacks/v2",
    captures,
  };
  async function catalog<T>(
    name: string,
    schema: z.ZodType<T>,
    fallback: T,
  ): Promise<T> {
    if (!directory) return fallback;
    const path = resolve(directory, name);
    const metadata = await optionalFile(path);
    if (!metadata) return fallback;
    return readDocument(
      schema,
      await readRegularInputFileBytes(path, repository, metadata),
      name,
    );
  }
  return {
    sources: await catalog("sources.json", sourceCatalogSchema, sources),
    sinks: await catalog<StackPacket["sinks"]>(
      "sinks.json",
      options.hypothesis ? hypothesisCatalog : sinkCatalogSchema,
      sinks,
    ),
    stacks,
  };
}

export function stackInputDigest({
  sources,
  sinks,
  stacks,
}: Pick<StackPacket, "sources" | "sinks" | "stacks">): string {
  return dependencyRecordHash({ sources, sinks, stacks });
}

/** Read the caller's documents once, before starting either analyzer. */
export async function prepareStackInput(
  options: PacketOptions,
): Promise<StackPacket> {
  const { endpointScope, signal } = options;
  const subject: StackSubject = options.hypothesis
    ? { hypothesis: options.hypothesis }
    : { cve: options.cve };
  const documents = await readInputs(options, subject);
  const { sources, sinks } = documents;
  if (sinks.cve !== subject.cve)
    throw new Error(
      "The supplied sinks describe " +
        sinks.cve +
        ", expected " +
        subject.cve +
        ".",
    );
  if (subject.hypothesis) {
    if (
      sinks.advisory ||
      sinks.hypothesis?.package !== subject.hypothesis.package ||
      sinks.hypothesis?.description !== subject.hypothesis.description
    )
      throw new Error(
        "The supplied sinks must describe the same package hypothesis.",
      );
    const pkg = parseDependencyPackage(subject.hypothesis.package);
    for (const sink of sinks.sinks ?? []) resolveSink(sink, pkg);
  }
  uniqueIds([...sources.sources, ...(sinks.sinks ?? [])], "endpoint");
  checkEndpointScope(endpointScope, documents);
  const { advisoryDetails, triggerAnalysis } = sinks;
  if (advisoryDetails && subject.cve) {
    uniqueIds(advisoryDetails, "advisory");
    for (const record of advisoryDetails)
      if (record.id !== subject.cve && !record.aliases?.includes(subject.cve))
        throw new Error(
          "Advisory " + record.id + " does not identify " + subject.cve + ".",
        );
  }
  if (triggerAnalysis) {
    if (!advisoryDetails || !subject.cve)
      throw new Error("Trigger analysis requires the frozen advisory records.");
    validateTriggerAnalysis(
      { cve: subject.cve, sinks: sinks.sinks ?? [], advisoryDetails },
      triggerAnalysis,
    );
  }
  const target = await readDependencyTarget(options.repository, signal);
  if (!target)
    throw new Error(
      "The stacks analyzer requires a Git checkout with a local HEAD.",
    );
  signal?.throwIfAborted();
  return {
    target,
    endpointScope,
    inputDigest: stackInputDigest(documents),
    ...documents,
  };
}

export function stackPacketJsonSchema() {
  return z.toJSONSchema(
    z.union([
      sourceCatalogSchema,
      sinkCatalogSchema,
      hypothesisCatalog,
      stacksSchema,
    ]),
    { reused: "ref", io: "input" },
  );
}
