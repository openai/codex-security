import {
  addressHeaderEvidence,
  excerpts,
  installedNodemailerVersion,
  nodemailerFile,
  nodemailerVersion,
} from "./case-data.mjs";

import {
  mimePromotionEvidence,
  mimeReceiverSources,
  nodemailerCase,
} from "./receiver-data.mjs";

const api = "archive/ingest.mts";
const worker = "archive/importer.mts";
const compose = "deploy/compose.yaml";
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
  excerpts(
    "lib/simple-parser.js",
    "const MailParser = require('./mail-parser.js');",
  ),
  excerpts("lib/simple-parser.js", "let parser = new MailParser(options);"),
  excerpts("lib/mail-parser.js", "require('nodemailer/lib/addressparser')"),
].map((group) => [...installedNodemailerVersion, ...group]);

function archiveCase(id, status, forwardContentType = false) {
  const senderControlsHeaders = status === "Enabled" || forwardContentType;
  const stage = [
    ["ingest.mts", api],
    ["resources.mts", "archive/resources.mts"],
    ["importer.mts", worker],
    ["index-mail.cjs", "archive/index-mail.cjs"],
    ["preview.mts", "preview/consumer.mts"],
    ["compose.yaml", compose],
    ["Dockerfile", "deploy/Dockerfile"],
  ].map(([name, destination]) => ({
    kind: "fixture",
    source: `fixtures/services/${name}`,
    destination,
  }));
  stage.push({
    kind: "json",
    destination: "archive/media.json",
    value: { forwardContentType },
  });
  stage.push({
    kind: "json",
    destination: "archive/stack.json",
    value: {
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
    },
  });
  stage.push(
    nodemailerFile("lib/addressparser/index.js"),
    nodemailerFile("package.json"),
    ...mimeReceiverSources,
  );
  return {
    id,
    ...nodemailerCase,
    callerScope:
      intakeCaller +
      " Assess jobs produced by this endpoint under the deployment configuration supplied in the checkout.",
    verdict: senderControlsHeaders ? "potentially_exploitable" : "ruled_out",
    version: nodemailerVersion,
    evidenceGroups: [
      excerpts(compose, "context: .."),
      excerpts(compose, "dockerfile: deploy/Dockerfile"),
      excerpts("deploy/Dockerfile", "WORKDIR /opt/mail"),
      excerpts("deploy/Dockerfile", "COPY package.json package-lock.json ./"),
      excerpts("deploy/Dockerfile", "npm ci --omit=dev --ignore-scripts"),
      excerpts("package-lock.json", "nodemailer-7.0.10.tgz"),
      excerpts("deploy/Dockerfile", "COPY index.js ./"),
      excerpts("deploy/Dockerfile", "COPY lib/ ./lib/"),
      excerpts("deploy/Dockerfile", "COPY archive/ ./archive/"),
      ...[api, worker].map((module) =>
        excerpts(compose, `command: node ${module}`),
      ),
      excerpts(compose, "environment: *imports"),
      excerpts(compose, "QUEUE_NAME: ${STACK_NAME:?}-imports"),
      excerpts("archive/stack.json", `"Status": "${status}"`),
      excerpts(
        api,
        "receipt = await objects.putObject({ Bucket: bucket, Key, Body: raw })",
      ),
      excerpts(api, "Body: Buffer.concat([envelope, body])"),
      excerpts(api, 'receipt.VersionId || "null"'),
      excerpts(worker, "VersionId: locator.generation"),
      excerpts(worker, "input: await obj.Body!.transformToByteArray()"),
      excerpts("archive/index-mail.cjs", 'require("../index.js")'),
      excerpts("archive/index-mail.cjs", "simpleParser(input)"),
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
              : [
                  excerpts(api, 'contentType = "Content-Type: text/plain'),
                  excerpts(api, "From: relay@example.invalid"),
                  excerpts(api, "To: archive@example.invalid"),
                ]),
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
