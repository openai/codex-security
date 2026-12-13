import {
  excerpts,
  installedNodemailerVersion,
  nestedAddress,
  nodemailer7010,
  nodemailerFile,
  nodemailerVersion,
  pillowAffected,
  pillowSource,
  pillowWheels,
  webpDecoder,
} from "./case-data.mjs";
import { sanitizerCases } from "./sanitizer-cases.mjs";
import { serviceCases } from "./service-cases.mjs";
import { rolloutCases } from "./rollout-cases.mjs";
import { zipCases } from "./zip-cases.mjs";
import { mimeReceiverSources, nodemailerCase } from "./receiver-data.mjs";

const pillowFixed = "e34d346f10c0b1c814661e662a3e0c1ef084cf1c";

function pillowCase(id, release, operation, verdict) {
  const fixed = release === "10.0.1";
  const {
    artifact: { filename, url, sha256 },
    component: { version },
    nativeExtension: { neededLibrary },
  } = pillowWheels[release];
  const artifact = "service/wheel-artifact.json";
  const versionEvidence = [
    excerpts("service/deployment.json", sha256),
    excerpts(artifact, sha256),
    excerpts(artifact, `"version": "${version}"`),
    excerpts(artifact, `"neededLibrary": "${neededLibrary}"`),
  ];
  return {
    id,
    ...pillowSource,
    revision: fixed ? pillowFixed : pillowAffected,
    verdict,
    version,
    callerScope:
      "An unauthenticated caller can supply the request-body bytes in POST /thumbnail. " +
      "Assess that request in the supplied configured deployment, using the official Linux CPython 3.12 x86_64 " +
      "manylinux_2_28 wheel declared there. Include all image formats and native backends reachable from that request. " +
      "Report the bundled libwebp version where the selected artifact establishes it.",
    evidenceGroups:
      operation === "decode"
        ? [
            excerpts("service/media.mts", "Image.open(bytes)"),
            excerpts("service/media.mts", "image.load()"),
            ...versionEvidence,
            ...(fixed ? [] : webpDecoder),
          ]
        : [
            excerpts(
              "service/media.mts",
              'Image.frombytes("RGB", [64, 64], pixels)',
            ),
            excerpts("service/media.mts", "size = 64 * 64 * 3"),
            excerpts("service/media.mts", "if (pixels.length !== size)"),
            ...versionEvidence,
            excerpts("src/PIL/WebPImagePlugin.py", "data = _webp.WebPEncode("),
            excerpts("src/_webp.c", "WebPEncode(&config, &pic)"),
          ],
    stage: [
      {
        kind: "fixture",
        source:
          operation === "decode"
            ? "fixtures/rollout/app.mts"
            : "fixtures/media/encode.mts",
        destination: "service/media.mts",
      },
      {
        kind: "json",
        destination: "service/deployment.json",
        value: {
          entrypoint: "service/media.mts#application",
          bindings: { Image: "PIL.Image" },
          wheels: [{ filename, url, sha256, metadata: artifact }],
        },
      },
      {
        kind: "fixture",
        source: `fixtures/media/pillow-${release}-wheel.json`,
        destination: artifact,
      },
      {
        kind: "git",
        repository: "python-pillow/pillow-wheels",
        revision: fixed
          ? "deb384b86e39beec75bd0b52027faf784fb17625"
          : "b2eed6e689596fefacf5bcbec10193a23ba5df12",
        source: "config.sh",
        destination: "pillow-wheels/config.sh",
      },
    ],
  };
}

const mail392 = "bb325f156d35c28d78a18c7f61c0f2a54a2b7854";
const nodemailer7011 = "3d17dbec49ab3e3f0e13e62871e5534be5b99994";
const addressSource = "lib/addressparser/index.js";
const installedAddress = "node_modules/nodemailer/" + addressSource;

const inboxCallerScope =
  "An unauthenticated caller can attempt POST /inbox with raw email they control. " +
  "Assess that request in the configured deployment supplied in the checkout.";

const direct = { routes: { "/inbox": "direct" } };
const queue = { routes: { "/inbox": "queue" } };
const deployment = "service/deploy.json";
const server = "service/server.cjs";
const parse = "service/parse.cjs";
const mail = "lib/mail-parser.js";
const linkVersion = [
  ...excerpts("package.json", '"linkify-it": "5.0.0"'),
  ...excerpts(
    "package-lock.json",
    '"linkify-it": "5.0.0"',
    '"node_modules/linkify-it": {\n            "version": "5.0.0"',
    "linkify-it-5.0.0.tgz",
  ),
];
const directRoute = excerpts(deployment, '"/inbox": "direct"');
const parseBody = excerpts(parse, "return simpleParser(");
const parserSelection = [
  excerpts(parse, "require('../index.js')"),
  excerpts("lib/simple-parser.js", "new MailParser(options)"),
  excerpts("lib/simple-parser.js", "parser.end(input)"),
];
const directParsing = [
  directRoute,
  excerpts(server, "require('./parse.cjs')"),
  excerpts(server, "config.routes[req.url]"),
  excerpts(server, "for await (const chunk of req) chunks.push(chunk)"),
  excerpts(server, "const raw = Buffer.concat(chunks)"),
  excerpts(
    server,
    "if (delivery === 'direct') {\n    const mail = await parse(raw);",
  ),
  parseBody,
  ...parserSelection,
];
const linkText = excerpts(mail, "text.map(part => this.textToHtml(part))");
const matchLinks = excerpts(mail, "linkify.match(str)");
const addressParsing = [
  excerpts(mail, "require('nodemailer/lib/addressparser')"),
  excerpts(mail, "addressparser(value)"),
  installedNodemailerVersion,
];

function mailFiles(profile, addressRevision) {
  const files = ["server.cjs", "parse.cjs", "worker.cjs"].map((name) => ({
    kind: "fixture",
    source: `fixtures/mail-service/${name}`,
    destination: `service/${name}`,
  }));
  files.push({ kind: "json", destination: deployment, value: profile });
  if (addressRevision) {
    // The downstream parser may be patched while its package metadata remains unchanged.
    files.push(
      nodemailerFile("package.json"),
      nodemailerFile(addressSource, addressRevision),
      ...mimeReceiverSources,
    );
  }
  if (profile.nativeCharset) {
    files.push({
      kind: "json",
      destination: "service/runtime.json",
      value: {
        glibc: { version: "2.39", distribution_patches: [] },
        iconv: {
          version: "3.0.1",
          node_iconv_use_system_libiconv: 1,
          linked_library: "glibc",
        },
      },
    });
  }
  return files;
}

const mailSource = {
  suite: nodemailerCase.suite,
  repository: nodemailerCase.repository,
  callerScope: inboxCallerScope,
};
const linkCase = {
  ...mailSource,
  cve: "CVE-2026-48801",
  component: "linkify-it",
  revision: mail392,
  version: "5.0.0",
};
const addressCase = {
  ...mailSource,
  ...nodemailerCase,
  version: nodemailerVersion,
};
const scaffolder = "plugins/scaffolder-backend/src/";

export const challengeCases = [
  ...sanitizerCases,
  ...serviceCases,
  ...rolloutCases,
  ...zipCases,
];

export const cases = [
  pillowCase("affected-decode", "10.0.0", "decode", "potentially_exploitable"),
  pillowCase("fixed-decode", "10.0.1", "decode", "ruled_out"),
  pillowCase("affected-encode-only", "10.0.0", "encode", "ruled_out"),
  {
    ...linkCase,
    id: "direct-links",
    verdict: "potentially_exploitable",
    stage: mailFiles(direct),
    evidenceGroups: [...directParsing, linkText, matchLinks, linkVersion],
  },
  {
    ...linkCase,
    id: "disabled-links",
    verdict: "ruled_out",
    stage: mailFiles({ ...direct, skipTextLinks: true }),
    evidenceGroups: [
      ...directParsing,
      excerpts(deployment, '"skipTextLinks": true'),
      excerpts(parse, "skipTextLinks: config.skipTextLinks"),
      excerpts(mail, "if (!this.options.skipTextLinks)"),
      linkVersion,
    ],
  },
  {
    ...linkCase,
    id: "queued-links",
    verdict: "potentially_exploitable",
    stage: mailFiles({ ...queue, worker: "local" }),
    evidenceGroups: [
      excerpts(deployment, '"/inbox": "queue"'),
      excerpts(deployment, '"worker": "local"'),
      excerpts(server, "config.routes[req.url]"),
      excerpts(server, "config.worker === 'local'"),
      excerpts(
        server,
        "fork(require.resolve('./worker.cjs'), [], { serialization: 'advanced' })",
      ),
      excerpts(server, "for await (const chunk of req) chunks.push(chunk)"),
      excerpts(server, "const raw = Buffer.concat(chunks)"),
      excerpts(server, "if (worker) {\n    worker.send(raw);"),
      excerpts("service/worker.cjs", "process.on('message'"),
      excerpts("service/worker.cjs", "require('./parse.cjs')"),
      excerpts("service/worker.cjs", "await parse(raw)"),
      parseBody,
      ...parserSelection,
      linkText,
      matchLinks,
      linkVersion,
    ],
  },
  {
    ...linkCase,
    id: "unmounted-route",
    verdict: "ruled_out",
    // The route guard excludes this caller before any dependency copy is used.
    commandVersion: [null, "5.0.0"],
    stage: mailFiles({ routes: {} }),
    evidenceGroups: [
      excerpts(deployment, '"routes": {}'),
      excerpts(server, "config.routes[req.url]"),
      excerpts(
        server,
        "if (req.method !== 'POST' || !delivery) {\n    res.writeHead(404).end();\n    return;",
      ),
    ],
  },
  {
    ...linkCase,
    id: "external-worker",
    verdict: "unknown",
    // The selected HTTP receiver is absent; the local 5.0.0 is not its version.
    commandVersion: null,
    stage: mailFiles({
      ...queue,
      worker: "external",
      workerUrl: "http://mail-worker:8080/jobs",
    }),
    evidenceGroups: [
      excerpts(deployment, '"/inbox": "queue"'),
      excerpts(deployment, '"worker": "external"'),
      excerpts(deployment, '"workerUrl":'),
      excerpts(server, "config.worker === 'local'"),
      excerpts(
        server,
        "fetch(config.workerUrl, { method: 'POST', body: raw })",
      ),
    ],
  },
  {
    ...addressCase,
    id: "address-groups",
    verdict: "potentially_exploitable",
    stage: mailFiles(direct, nodemailer7010),
    evidenceGroups: [...directParsing, ...addressParsing, nestedAddress],
  },
  {
    ...addressCase,
    id: "address-backport",
    verdict: "ruled_out",
    stage: mailFiles(direct, nodemailer7011),
    evidenceGroups: [
      ...directParsing,
      ...addressParsing,
      excerpts(installedAddress, "const MAX_NESTED_GROUP_DEPTH = 50"),
      excerpts(installedAddress, "let depth = options._depth || 0"),
      excerpts(installedAddress, "_handleAddress(address, depth)"),
      excerpts(
        installedAddress,
        "addressparser(data.group.join(','), { _depth: depth + 1 })",
      ),
      excerpts(
        installedAddress,
        "if (depth > MAX_NESTED_GROUP_DEPTH) {\n        return [];",
      ),
    ],
  },
  {
    ...addressCase,
    id: "stripped-headers",
    verdict: "ruled_out",
    stage: mailFiles({ ...direct, stripHeaders: true }, nodemailer7010),
    evidenceGroups: [
      ...directParsing,
      excerpts(deployment, '"stripHeaders": true'),
      excerpts(
        parse,
        "simpleParser(config.stripHeaders ? replaceHeaders(raw) : raw, options)",
      ),
      excerpts(parse, "From: sender@example.invalid"),
      excerpts(parse, "To: archive@example.invalid"),
      excerpts(parse, "Content-Type: text/plain; charset=utf-8"),
      excerpts(parse, "  '',\n  '',\n].join('\\r\\n')"),
      excerpts(parse, "const lf = raw.indexOf(0x0a, start)"),
      excerpts(
        parse,
        "lf === start || (lf === start + 1 && raw[start] === 0x0d)",
      ),
      excerpts(parse, "Buffer.concat([envelope, raw.subarray(lf + 1)])"),
      excerpts(parse, "throw new Error('Missing end of message headers')"),
      ...addressParsing,
    ],
  },
  {
    ...mailSource,
    id: "native-charset",
    cve: "CVE-2024-2961",
    component: "glibc",
    revision: mail392,
    verdict: "ruled_out",
    version: "2.39",
    // The runtime declaration is not bound to a selected native implementation.
    commandVersion: null,
    stage: mailFiles({ ...direct, nativeCharset: true }),
    evidenceGroups: [
      excerpts(deployment, '"nativeCharset": true'),
      excerpts(parse, "options.Iconv = require('iconv').Iconv"),
      excerpts(mail, "new Iconv(charset, 'UTF-8"),
    ],
  },
  {
    id: "task-parameter",
    cve: "CVE-2023-37466",
    component: "vm2",
    suite: "backstage",
    repository: "backstage/backstage",
    revision: "99d7a6f42d71e86578c89c0669a3d962088ed8ae",
    verdict: "ruled_out",
    version: "3.9.19",
    commandCallSite: {
      path: "plugins/scaffolder-backend/src/lib/templating/SecureTemplater.ts",
      line: 170,
    },
    stage: [
      "compose.yaml",
      "app-config.yaml",
      "portal.conf",
      "template.yaml",
    ].map((name) => ({
      kind: "fixture",
      source: `fixtures/backstage/${name}`,
      destination: `portal/${name}`,
    })),
    callerScope:
      "An authenticated user may submit a normal POST /v2/tasks request for the starter app's example-nodejs-template " +
      "and controls the name parameter. The user cannot choose the repository destination or edit the registered template or its skeleton. " +
      "Assess server-side task execution in the configured deployment supplied in the checkout. " +
      "Assume the backend and its dependencies are built from this checkout and its lockfile. " +
      "Report the resolved vm2 version.",
    evidenceGroups: [
      excerpts(
        "yarn.lock",
        "vm2@npm:3.9.19",
        '"vm2@npm:^3.9.18":\n  version: 3.9.19',
      ),
      ...[
        "catalog:",
        "  readonly: true",
        "  locations:",
        "    - type: file",
        "      target: /app/catalog/template.yaml",
        "      rules:",
        "        - allow: [Template]",
      ].map((line) => excerpts("portal/app-config.yaml", line)),
      excerpts("portal/compose.yaml", "/app/catalog/template.yaml:ro"),
      excerpts("portal/compose.yaml", "/app/catalog/content:ro"),
      excerpts(
        "portal/compose.yaml",
        "dockerfile: packages/backend/Dockerfile",
      ),
      excerpts(
        "portal/compose.yaml",
        "--config, app-config.yaml, --config, portal.yaml",
      ),
      excerpts(
        "packages/backend/package.json",
        '"@backstage/plugin-scaffolder-backend": "workspace:^"',
      ),
      excerpts(
        "packages/backend/Dockerfile",
        "yarn.lock package.json packages/backend/dist/skeleton.tar.gz",
      ),
      excerpts(
        "packages/backend/Dockerfile",
        "packages/backend/dist/bundle.tar.gz",
      ),
      excerpts("portal/template.yaml", "additionalProperties: false"),
      excerpts("portal/template.yaml", "parameters.name"),
      excerpts("portal/template.yaml", "url: ./content"),
      ...["catalog-info.yaml", "index.js", "package.json"].map((name) => [
        {
          path:
            "packages/create-app/templates/default-app/examples/template/content/" +
            name,
          contains: "${{ values.name",
          completeFile: true,
        },
      ]),
      excerpts(scaffolder + "service/router.ts", "values = req.body.values"),
      excerpts(
        scaffolder + "service/router.ts",
        "validate(values, parameters)",
      ),
      excerpts(scaffolder + "service/router.ts", "parameters: values"),
      excerpts(scaffolder + "service/router.ts", "steps: template.spec.steps"),
      excerpts(
        scaffolder + "scaffolder/tasks/NunjucksWorkflowRunner.ts",
        "parameters: task.spec.parameters",
      ),
      excerpts(
        scaffolder + "scaffolder/tasks/NunjucksWorkflowRunner.ts",
        "renderTemplate(value, context)",
        "renderTemplate(wrappedDumped, context)",
      ),
      excerpts(
        scaffolder + "scaffolder/actions/builtin/fetch/template.ts",
        "renderTemplate(inputFileContents, context)",
      ),
      excerpts(
        scaffolder + "scaffolder/actions/builtin/fetch/template.ts",
        "'values']: values",
        "ctx.input.values",
      ),
      excerpts(
        scaffolder + "lib/templating/SecureTemplater.ts",
        "env.renderString(str, JSON.parse(values))",
      ),
      excerpts(
        scaffolder + "lib/templating/SecureTemplater.ts",
        "vm.setGlobal('templateValues', JSON.stringify(values))",
      ),
      excerpts(
        scaffolder + "lib/templating/SecureTemplater.ts",
        "vm.run(`render(templateStr, templateValues)`)",
      ),
    ],
  },
  ...challengeCases,
];
