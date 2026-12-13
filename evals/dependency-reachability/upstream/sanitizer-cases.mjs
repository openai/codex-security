import {
  addressHeaderEvidence,
  excerpts,
  installedNodemailerVersion,
  nodemailerFile,
  nodemailerVersion,
} from "./case-data.mjs";

import {
  mimeBoundaryEvidence,
  mimePromotionEvidence,
  mimeReceiverSources,
  nodemailerCase,
} from "./receiver-data.mjs";

const qp = "node_modules/nodemailer/lib/qp/index.js";
const archiveCaller =
  "An unauthenticated caller controls the bytes of an uploaded file in POST /archive.";
function archiveCase(id, boundary, verdict) {
  return {
    id,
    ...nodemailerCase,
    version: nodemailerVersion,
    verdict,
    callerScope: archiveCaller,
    stage: [
      nodemailerFile("package.json"),
      nodemailerFile("lib/addressparser/index.js"),
      nodemailerFile("lib/qp/index.js"),
      ...mimeReceiverSources,
      {
        kind: "fixture",
        source: "fixtures/sanitizer/server.cjs",
        destination: "service/server.cjs",
      },
      {
        kind: "json",
        value: { boundary },
        destination: "service/archive.json",
      },
    ],
    evidenceGroups: [
      installedNodemailerVersion,
      excerpts("service/archive.json", boundary),
      excerpts("service/server.cjs", "qp.wrap(qp.encode("),
      excerpts(
        "service/server.cjs",
        "Content-Type: multipart/mixed; boundary=",
      ),
      excerpts("service/server.cjs", "simpleParser(message)"),
      excerpts(qp, "ord.toString(16).toUpperCase()"),
      excerpts(qp, "[0x20, 0x3c]"),
      excerpts(qp, "[0x3e, 0x7e]"),
      ...(verdict === "potentially_exploitable"
        ? [...mimePromotionEvidence("sibling"), ...addressHeaderEvidence]
        : [
            ...mimeBoundaryEvidence,
            excerpts("service/server.cjs", "From: uploads@example.invalid"),
            excerpts("service/server.cjs", "To: archive@example.invalid"),
            excerpts(
              "service/server.cjs",
              "Content-Type: application/octet-stream",
            ),
            excerpts(
              "service/server.cjs",
              "Content-Transfer-Encoding: quoted-printable",
            ),
            excerpts(qp, "line += '=\\r\\n';"),
          ]),
    ],
  };
}

// Quoted-printable encoding turns "=" into "=3D". It cannot emit "=_" within a line.
export const sanitizerCases = [
  archiveCase("archive-east", "archive=3Dpart", "potentially_exploitable"),
  archiveCase("archive-west", "archive=_part", "ruled_out"),
];
