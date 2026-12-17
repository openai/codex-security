import {
  addressHeaderEvidence,
  excerpts,
  fixture,
  installedNodemailerVersion,
  nodemailerFile,
  nodemailerVersion,
  required,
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
      fixture("sanitizer/server.cjs", "service/server.cjs"),
      {
        kind: "json",
        value: { boundary },
        destination: "service/archive.json",
      },
    ],
    evidenceGroups: [
      installedNodemailerVersion,
      excerpts("service/archive.json", boundary),
      ...required(
        "service/server.cjs",
        "qp.wrap(qp.encode(",
        "Content-Type: multipart/mixed; boundary=",
        "simpleParser(message)",
      ),
      excerpts(qp, "ord.toString(16).toUpperCase()"),
      excerpts(qp, "[0x20, 0x3c]"),
      excerpts(qp, "[0x3e, 0x7e]"),
      ...(verdict === "potentially_exploitable"
        ? [...mimePromotionEvidence("sibling"), ...addressHeaderEvidence]
        : [
            ...mimeBoundaryEvidence,
            ...required(
              "service/server.cjs",
              "From: uploads@example.invalid",
              "To: archive@example.invalid",
              "Content-Type: application/octet-stream",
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
