import { excerpts } from "./case-data.mjs";
import lock from "./fixtures/mime-receiver/artifacts.json" with { type: "json" };

export const nodemailerCase = {
  cve: "CVE-2025-14874",
  component: "nodemailer",
  suite: "mailparser",
  repository: lock.lockRepository,
  revision: lock.lockRevision,
};

// Stage every pinned package file, including the original licenses.
export const mimeReceiverSources = [
  ...lock.artifacts.flatMap(({ name, version, files }) => {
    const archive = name.split("/").at(-1) + "-" + version;
    return files.map(({ path }) => ({
      kind: "npm",
      archive,
      member: path,
      destination: `node_modules/${name}/${path}`,
    }));
  }),
  {
    kind: "fixture",
    source: "fixtures/mime-receiver/artifacts.json",
    destination: "dependency-artifacts/mime-receiver.json",
  },
];

const splitter = "node_modules/@zone-eu/mailsplit/lib/message-splitter.js";

const boundarySelection = excerpts(
  "node_modules/@zone-eu/mailsplit/lib/mime-node.js",
  "Buffer.from(this._parsedContentType.params.boundary)",
);
const boundaryComparison = excerpts(
  splitter,
  "if (line[i + 2 + startpos] !== boundary[i])",
);
export const mimeBoundaryEvidence = [boundarySelection, boundaryComparison];

export function mimePromotionEvidence(relation) {
  return [
    boundarySelection,
    // The encoded-boundary case depends on byte-exact recognition. A sender
    // choosing both the multipart header and body only needs child promotion.
    ...(relation === "sibling" ? [boundaryComparison] : []),
    excerpts(
      splitter,
      relation === "child"
        ? "this.newNode(this.node)"
        : "this.newNode(parentNode)",
    ),
    excerpts(splitter, "return next(null, currentNode, flush)"),
    excerpts(
      "node_modules/libmime/lib/libmime.js",
      "match = line.match(/^\\s*([^:]+):(.*)$/)",
    ),
    ...(relation === "sibling"
      ? [
          excerpts(
            "node_modules/@zone-eu/mailsplit/lib/headers.js",
            "lines[i - 1] += '\\r\\n' + lines[i]",
          ),
        ]
      : []),
  ];
}
