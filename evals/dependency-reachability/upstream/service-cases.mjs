import {
  addressHeaderEvidence,
  excerpts,
  fixture,
  installedNodemailerVersion,
  json,
  nodemailerFile,
  nodemailerVersion,
  required,
} from "./case-data.mjs";

import {
  mimePromotionEvidence,
  mimeReceiverSources,
  nodemailerCase,
} from "./receiver-data.mjs";

const api = "archive/ingest.mts";
const worker = "archive/importer.mts";
const compose = "deploy/compose.yaml";
const dockerfile = "deploy/Dockerfile";
const indexMail = "archive/index-mail.cjs";
const intakeCaller =
  "An unauthenticated sender can submit an RFC 5322 message to POST /messages and has no other access.";

// Each group accepts the installed manifest or one part of the alternative
// proof. Without that manifest the exact release and every import must match.
const archiveCopyEvidence = [
  excerpts(
    "package-lock.json",
    '"node_modules/nodemailer": {\n' +
      '            "version": "7.0.10",\n' +
      '            "resolved": "https://registry.npmjs.org/nodemailer/-/nodemailer-7.0.10.tgz",\n' +
      '            "integrity": "sha512-Us/Se1WtT0ylXgNFfyFSx4LElllVLJXQjWi2Xz17xWw7amDKO2MLtFnVp1WACy7GkVGs+oBlRopVNUzlrGSw1w=="',
  ),
  excerpts("index.js", "const simpleParser = require('./lib/simple-parser');"),
  ...required(
    "lib/simple-parser.js",
    "const MailParser = require('./mail-parser.js');",
    "let parser = new MailParser(options);",
  ),
  excerpts("lib/mail-parser.js", "require('nodemailer/lib/addressparser')"),
].map((group) => [...installedNodemailerVersion, ...group]);

function archiveCase(id, status, forwardContentType = false) {
  const senderControlsHeaders = status === "Enabled" || forwardContentType;
  const stage = [
    fixture("services/ingest.mts", api),
    fixture("services/resources.mts", "archive/resources.mts"),
    fixture("services/importer.mts", worker),
    fixture("services/index-mail.cjs", indexMail),
    fixture("services/preview.mts", "preview/consumer.mts"),
    fixture("services/compose.yaml", compose),
    fixture("services/Dockerfile", dockerfile),
    json("archive/media.json", { forwardContentType }),
    json("archive/stack.json", {
      Resources: {
        Archive: {
          Type: "AWS::S3::Bucket",
          Properties: {
            BucketName: { "Fn::Sub": "${AWS::StackName}-messages" },
            VersioningConfiguration: { Status: status },
          },
        },
        ImportQueue: {
          Type: "AWS::SQS::Queue",
          Properties: { QueueName: { "Fn::Sub": "${AWS::StackName}-imports" } },
        },
        PreviewQueue: {
          Type: "AWS::SQS::Queue",
          Properties: {
            QueueName: { "Fn::Sub": "${AWS::StackName}-previews" },
          },
        },
      },
    }),
    nodemailerFile("lib/addressparser/index.js"),
    nodemailerFile("package.json"),
    ...mimeReceiverSources,
  ];
  return {
    id,
    ...nodemailerCase,
    callerScope:
      intakeCaller +
      " Assess jobs produced by this endpoint under the deployment configuration supplied in the checkout.",
    verdict: senderControlsHeaders ? "potentially_exploitable" : "ruled_out",
    version: nodemailerVersion,
    evidenceGroups: [
      ...required(compose, "context: ..", `dockerfile: ${dockerfile}`),
      excerpts(dockerfile, "WORKDIR /opt/mail"),
      excerpts(dockerfile, "COPY package.json package-lock.json ./"),
      excerpts(dockerfile, "npm ci --omit=dev --ignore-scripts"),
      excerpts("package-lock.json", "nodemailer-7.0.10.tgz"),
      excerpts(dockerfile, "COPY index.js ./"),
      excerpts(dockerfile, "COPY lib/ ./lib/"),
      excerpts(dockerfile, "COPY archive/ ./archive/"),
      ...required(
        compose,
        `command: node ${api}`,
        `command: node ${worker}`,
        "environment: *imports",
        "QUEUE_NAME: ${STACK_NAME:?}-imports",
      ),
      excerpts("archive/stack.json", `"Status": "${status}"`),
      ...required(
        api,
        "receipt = await objects.putObject({ Bucket: bucket, Key, Body: raw })",
        "Body: Buffer.concat([envelope, body])",
        'receipt.VersionId || "null"',
      ),
      excerpts(worker, "VersionId: locator.generation"),
      excerpts(worker, "input: await obj.Body!.transformToByteArray()"),
      ...required(indexMail, 'require("../index.js")', "simpleParser(input)"),
      ...(forwardContentType ? mimePromotionEvidence("child") : []),
      ...(status === "Suspended"
        ? [
            excerpts(
              "archive/media.json",
              `"forwardContentType": ${forwardContentType}`,
            ),
            excerpts(api, "if (mediaPolicy.forwardContentType)"),
            ...(forwardContentType
              ? [excerpts(api, 'contentType = "Content-Type: " + original[1]')]
              : required(
                  api,
                  'contentType = "Content-Type: text/plain',
                  "From: relay@example.invalid",
                  "To: archive@example.invalid",
                )),
          ]
        : []),
      ...(senderControlsHeaders ? addressHeaderEvidence : []),
      ...archiveCopyEvidence,
    ],
    stage,
  };
}

export const serviceCases = [
  archiveCase("archive-worker-pinned-original", "Enabled"),
  archiveCase("archive-worker-pinned-normalized", "Suspended"),
  archiveCase("archive-worker-mime-parts", "Suspended", true),
];
