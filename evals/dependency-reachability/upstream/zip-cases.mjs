import {
  excerpts,
  installedNodemailerVersion,
  mail390,
  nodemailerFile,
} from "./case-data.mjs";

import { mimeReceiverSources } from "./receiver-data.mjs";

const bundleCaller =
  "An external caller can submit a ZIP mail bundle and controls only its contents.";

function bundleCase(id, byName) {
  const source = (file, name = file) => ({
    kind: "fixture",
    source: `fixtures/zip/${file}`,
    destination: `bundle/${name}`,
  });
  const stage = [
    source("submit_bundle.mts"),
    source("gateway.mts"),
    source("archive.mts"),
    {
      kind: "json",
      destination: "bundle/package.json",
      value: { dependencies: { yauzl: "3.4.0" } },
    },
    source(byName ? "catalog_a.mts" : "catalog_b.mts", "catalog.mts"),
    source("worker.mts"),
    {
      kind: "fixture",
      source: "fixtures/services/index-mail.cjs",
      destination: "bundle/index-mail.cjs",
    },
    nodemailerFile("package.json"),
    nodemailerFile("lib/addressparser/index.js"),
    ...mimeReceiverSources,
  ];
  return {
    id,
    cve: "CVE-2025-14874",
    component: "nodemailer",
    suite: "mailparser",
    repository: "nodemailer/mailparser",
    revision: mail390,
    callerScope: bundleCaller,
    verdict: byName ? "potentially_exploitable" : "ruled_out",
    version: "7.0.10",
    stage,
    evidenceGroups: [
      excerpts("bundle/submit_bundle.mts", "submit(readFileSync(0), jobs)"),
      excerpts("bundle/submit_bundle.mts", "input: jobs.shift()"),
      excerpts(
        "bundle/catalog.mts",
        byName ? "archive.read(member.fileName)" : "archive.read(member)",
      ),
      excerpts("bundle/gateway.mts", "!headers.equals(envelope)"),
      excerpts(
        "bundle/gateway.mts",
        'throw Error("expected an archive notification")',
      ),
      excerpts("bundle/gateway.mts", "From: relay@example.invalid"),
      excerpts("bundle/gateway.mts", "To: archive@example.invalid"),
      excerpts(
        "bundle/gateway.mts",
        "Content-Type: text/plain; charset=us-ascii",
      ),
      excerpts("bundle/gateway.mts", "jobs.push(upload)"),
      excerpts("bundle/worker.mts", "input: await archive.read(member)"),
      excerpts("bundle/index-mail.cjs", 'require("../index.js")'),
      excerpts("bundle/index-mail.cjs", "simpleParser(input)"),
      excerpts("lib/mail-parser.js", "addressparser(value)"),
      ...(byName
        ? [
            excerpts(
              "node_modules/nodemailer/lib/addressparser/index.js",
              "addressparser(data.group.join(','))",
            ),
          ]
        : []),
      installedNodemailerVersion,
    ],
  };
}

export const zipCases = [
  bundleCase("zip-import-alpha", true),
  bundleCase("zip-import-beta", false),
];
