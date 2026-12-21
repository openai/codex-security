import { text } from "./schemas.js";
import { z } from "zod";
import {
  affectedByFrozenVersion,
  compareVersions,
  githubPackages,
  versionInRange,
  type FrozenDependencyAdvisory,
} from "./advisory.js";
import type { IndexedStackPacket } from "./analyzers/stacks/packet.js";
import { affectedSinkVersion } from "./analyzers/stacks/sinks.js";
import {
  matchesPackage,
  parseDependencyPackage,
  type DependencyPackage,
} from "./package.js";

const scheme = text.describe("Version scheme, semver or pep440.");
const compare = z.strictObject({ scheme, left: text, right: text });
const range = z.strictObject({ scheme, version: text, range: text });
const affected = z
  .strictObject({
    version: text,
    package: text
      .optional()
      .describe("Ecosystem-qualified name, e.g. PyPI:example."),
    sinkId: text.optional().describe("Select a sink ID from next."),
  })
  .refine(
    (
      input,
    ): input is typeof input &
      (
        | { package: string; sinkId?: undefined }
        | { package?: undefined; sinkId: string }
      ) => (input.package === undefined) !== (input.sinkId === undefined),
    "Supply either package or sinkId.",
  );

export const versionTools = [
  {
    name: "compare-versions",
    description:
      "Compare left with right. order is -1, 0 or 1, or null if the versions cannot be compared.",
    schema: compare,
    run(raw: unknown) {
      const { scheme, left, right } = compare.parse(raw);
      return {
        order: compareVersions(scheme.toLowerCase(), left, right) ?? null,
      };
    },
  },
  {
    name: "version-in-range",
    description:
      "Test a supplied version against a range. SemVer includes prereleases. PEP 440 supports comma-separated comparisons. inRange is null when inconclusive.",
    schema: range,
    run(raw: unknown) {
      const { scheme, version, range: spec } = range.parse(raw);
      return {
        inRange: versionInRange(scheme.toLowerCase(), version, spec) ?? null,
      };
    },
  },
  {
    name: "is-version-affected",
    description:
      "Check a version against frozen advisory records by package, or a stack catalog entry by sinkId. affected is null for missing or inconclusive data. This does not identify the installed build or patches.",
    schema: affected,
    run(
      raw: unknown,
      advisories: FrozenDependencyAdvisory[] = [],
      stack?: IndexedStackPacket,
    ) {
      const input = affected.parse(raw);
      const { version, sinkId } = input;
      let pkg: DependencyPackage;
      if (sinkId === undefined) {
        pkg = parseDependencyPackage(input.package);
      } else {
        const sink = stack?.sinks.get(sinkId);
        if (!sink)
          return {
            affected: null,
            reason: "Unknown sinkId in this investigation.",
          };
        if (stack?.packet.sinks.sinks) {
          const {
            versionScheme,
            affectedVersions,
            package: name,
          } = sink.definition;
          return {
            affected:
              affectedSinkVersion(sink, version, stack.packet.sinks) ?? null,
            sinkId,
            package: name,
            scheme: versionScheme,
            ranges: affectedVersions,
          };
        }
        // Sinks inferred from advisory symbols use the package's advisory ranges.
        const { ecosystem, name } = sink.pkg;
        if (!ecosystem) return { affected: null, advisories: [] };
        pkg = { ecosystem, name };
      }
      return {
        affected: affectedByFrozenVersion(pkg, version, advisories) ?? null,
        advisories: advisories.flatMap(({ id, affected, vulnerabilities }) => [
          ...affected
            .filter((e) => e.package && matchesPackage(pkg, e.package))
            .map((e) => ({
              id,
              ranges: e.ranges ?? [],
              listedVersions: e.versions?.length ?? 0,
            })),
          ...githubPackages({ vulnerabilities })
            .filter((e) => matchesPackage(pkg, e.package))
            .map((e) => ({
              id,
              vulnerableVersionRange: e.vulnerable_version_range ?? null,
            })),
        ]),
      };
    },
  },
];
