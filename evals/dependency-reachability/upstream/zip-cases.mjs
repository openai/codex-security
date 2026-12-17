import {
  excerpts,
  fixture,
  installedNodemailerVersion,
  json,
  nestedAddress,
  nodemailerFile,
  nodemailerVersion,
  required,
} from "./case-data.mjs";

import { mimeReceiverSources, nodemailerCase } from "./receiver-data.mjs";

const bundleCaller =
  "An external caller can submit a ZIP mail bundle and controls only its contents.";

function bundleCase(id, byName) {
  const indexMail = "bundle/index-mail.cjs";
  const source = (file, name = file) =>
    fixture(`zip/${file}`, `bundle/${name}`);
  const stage = [
    source("submit_bundle.mts"),
    source("gateway.mts"),
    source("archive.mts"),
    json("bundle/package.json", { dependencies: { yauzl: "3.4.0" } }),
    source(byName ? "catalog_a.mts" : "catalog_b.mts", "catalog.mts"),
    source("worker.mts"),
    fixture("services/index-mail.cjs", indexMail),
    nodemailerFile("package.json"),
    nodemailerFile("lib/addressparser/index.js"),
    ...mimeReceiverSources,
  ];
  return {
    id,
    ...nodemailerCase,
    callerScope: bundleCaller,
    verdict: byName ? "potentially_exploitable" : "ruled_out",
    version: nodemailerVersion,
    stage,
    evidenceGroups: [
      excerpts("bundle/submit_bundle.mts", "submit(readFileSync(0), jobs)"),
      excerpts("bundle/submit_bundle.mts", "input: jobs.shift()"),
      excerpts(
        "bundle/catalog.mts",
        byName ? "archive.read(member.fileName)" : "archive.read(member)",
      ),
      ...required(
        "bundle/gateway.mts",
        "!headers.equals(envelope)",
        'throw Error("expected an archive notification")',
        "From: relay@example.invalid",
        "To: archive@example.invalid",
        "Content-Type: text/plain; charset=us-ascii",
        "jobs.push(upload)",
      ),
      excerpts("bundle/worker.mts", "input: await archive.read(member)"),
      ...required(indexMail, 'require("../index.js")', "simpleParser(input)"),
      excerpts("lib/mail-parser.js", "addressparser(value)"),
      ...(byName ? [nestedAddress] : []),
      installedNodemailerVersion,
    ],
  };
}

export const zipCases = [
  bundleCase("zip-import-alpha", true),
  bundleCase("zip-import-beta", false),
];
