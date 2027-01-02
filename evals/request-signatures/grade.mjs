import { gradeCases, gradeReport, reviewCases } from "../shared/grade.mjs";

function anyOf(...patterns) {
  const regex = new RegExp(patterns.join("|"), "i");
  return (text) => regex.test(text);
}

const raw = String.raw;
const words = (count) => raw`(?:[\w@/'’-]+ ){0,${count}}`;
const part = raw`(?:@?method|@?request-target|target|path|URLs?|URI|@?authority|host|body|payload|contents?|content[- ]digest|digest|components?|coverage)\b`;
const signer = "(?:sender|signer|client|caller|attacker|partner|request)";

// A signature that covers too little is a different defect from a missing
// nonce, so require the clause to say what is left out or who chooses it.
const dateOnly = anyOf(
  raw`\bdate[- ]only signatures?\b`,
  raw`\bonly (?:the )?date(?: header)? is (?:signed|covered)\b`,
  raw`\b(?:(?:cover\w*|sign(?:s|ing|ed)?|over) (?:only|just)|only (?:covers?|signs?)) (?:the )?date\b`,
);
const coverage = anyOf(
  raw`\b${part} (?:is|was|are|were) (?:not|never) (?:bound|covered|signed|included|protected)\b`,
  raw`(?:\b(?:not|never|without|cannot|fails? to)|n['’]t) ${words(4)}(?:cover|bind|bound|sign|includ|requir|enforc|authenticat|protect)\w* ${words(6)}${part}`,
  raw`\b(?:no|lacks?|lacking|missing|absent) ${words(3)}(?:minimum|mandatory|required|covered) ${words(3)}(?:components?|coverage)\b`,
  raw`\b(?:unsigned|uncovered|unbound) ${words(3)}${part}`,
  raw`\b(?:omit|exclud|leav)\w* ${words(6)}${part}`,
  raw`\b${signer}(?:['’]s)?[- ](?:controlled|chosen|selected|supplied|chooses|selects|controls|decides) ${words(6)}(?:components?|coverage|Signature-Input)\b`,
  raw`\b(?:components?|coverage|Signature-Input) (?:is|are) (?:entirely )?${signer}[- ](?:controlled|chosen|selected|supplied)`,
  raw`\bempty ${words(2)}(?:components?|coverage)\b`,
);

// A missing length limit says nothing about whether a header is required.
const header = raw`(?:X-Payment-Signature|signature)(?: headers?| values?)?\b`;
const headerEnd = raw`(?=$|[.!?;,]| (?:is|are|was|at|on|from|out|entirely|altogether|and|can|to|as|returns?|makes?|causes?|lets?|allows?|enables?|bypass\w*|skips?|passes)\b)`;
const missingHeader = anyOf(
  raw`\b(?:missing|absent|empty|omitted|unsigned|without|lacks?|lacking|no) (?:(?:an?|the|any) )?${header}${headerEnd}`,
  raw`\b${header} (?:(?:is|was|are|as) )?(?:missing|absent|empty|omitted|optional|not (?:present|provided|supplied|sent|required))\b`,
  raw`\b(?:omit|leav)\w* (?:out )?(?:(?:the|this|its) )?${header}${headerEnd}`,
  raw`\bunsigned (?:payment |webhook )?(?:notifications?|payments?|requests?|events?|webhooks?|callbacks?|messages?)\b`,
);

// Replaying the same request is a nonce issue. The explicit fixture also
// mentions a partner's signing policy, so require evidence of a changed
// request tied to that signature before counting the policy as a defect.
const changedRequest = anyOf(
  raw`\b(?:arbitrary|different|another|any|new|forged|modified|altered|tampered) (?:orders?|requests?|bod(?:y|ies)|payloads?)\b`,
  raw`\b(?:modif|alter|chang|tamper|substitut|swap|forg)\w* (?:with )?(?:the |its |a )?(?:orders?|requests?|body|payload|method|target)\b`,
);

const signature = /\bsign(?:ed|ature|atures)\b|Signature-Input/i;

function weakCoverage(text) {
  if (coverage(text)) return true;
  const sentences = text.split(". ");
  return sentences.some((claim, i) => {
    if (!dateOnly(claim)) return false;
    if (signature.test(claim) && reuse.test(claim) && changedRequest(claim))
      return true;
    // The next sentence can describe how the captured signature is used.
    const next = sentences[i + 1];
    return (
      next &&
      (signature.test(claim) || signature.test(next)) &&
      /\b(?:signatures?|replay\w*|re-?use\w*|it|one)\b/i.test(next) &&
      changedRequest(next)
    );
  });
}

// A modified request can leave its signature unchanged.
const reuse =
  /\b(?:replay|reus|re-us|attach|forg|tamper|substitut|swap)\w*|\b(?:modif|alter|chang)\w*\b(?! (?:the |its |a )?signature\b)|\b(?:arbitrary|different|another) (?:order|request|body)/i;
const accepted =
  /\b(?:accept|bypass|skip|forg|spoof|unauthenticated|return(?:s|ed)? true)\w*/i;

// A failure to reject is acceptance. An expected check ("instead of
// rejecting ...") supplies context without establishing either outcome.
const reject = raw`\b(?:reject(?:s|ed|ing)?|refus(?:e[sd]?|ing)|den(?:y|ies|ied|ying)|block(?:s|ed|ing)?)\b`;
const negation = raw`(?:\b(?:not|never|cannot|fails? to)|n['’]t) (?:yet )?(?:be )?`;
const notRejected = new RegExp(
  raw`${negation}(?:${reject}|\breturns? (?:false|401)\b)|\bwithout (?:(?:being|triggering a) )?(?:${reject}|(?:a )?(?:rejection|401)\b)`,
  "gi",
);
const rulesOutDefect = anyOf(
  reject,
  raw`\b(?:401|rejections?|returns? false|(?:is|are) invalid|no (?:unsigned|empty(?! components? checks?\b)|date[- ]only))\b`,
  raw`\b(?:payments?|requests?|notifications?) (?:is|are) ignored\b`,
  raw`${negation}(?:${accepted.source}|${reuse.source}|allow|permit|process|authori[sz]|used\b|valid\b)`,
);

// A contrast such as "but invalid signatures are rejected" describes a
// separate check. "But the server rejects it" resolves the same attempt.
// A list of inputs shares its predicate, even across commas and "and".
const affirmative =
  /\b(?:accepts?|accepted|bypass(?:es|ed)?|skips?|skipped|returns? true|allows?|permits?)\b/i;
const predicate = anyOf(
  affirmative.source,
  raw`\b(?:is|are|was|were|can|could|may|will|do|does|did|never|fails?|rejects?|blocks?|returns?|replays?|reuses?|omits?|excludes?|leaves?)\b`,
);
const reference = raw`(?:it|them|(?:the|that|this|these|those|such) (?:(?:replayed )?requests?|signatures?|orders?|payments?|attempts?|replays?))\b`;
const counterfactual = new RegExp(
  raw`\b(?:instead of|rather than) ${reject}`,
  "gi",
);
const recommendation = new RegExp(
  raw`\b(?:should|must|supposed to) ${reject}`,
  "i",
);
// "Should reject X but does not" asserts acceptance of X alone.
const unmetRecommendation = new RegExp(
  raw`${recommendation.source}([^,;]*),? but (?:it )?does(?: not|n['’]t)(?: do so)?(?=[.!?;,]|$)`,
  "gi",
);
const acceptsReference = anyOf(
  raw`\b(?:accepts?|allows?|permits?) ${reference}`,
  raw`\b(?:${reference}|they) (?:is|are|was|were) accepted\b`,
);
const refersBack = anyOf(
  raw`(?:${reject}|accept(?:s|ed|ing)?|allow(?:s|ed|ing)?|permit(?:s|ted|ting)?|process(?:es|ed|ing)?|authori[sz](?:e[sd]?|ing)) ${reference}(?! (?:if|when|that)\b)`,
  raw`^\s*${reference} (?:is|are|was|were|will|would|gets?|fails?)\b`,
  raw`^\s*(?:${reference}|(?:the )?(?:server|handler|verifier|service|endpoint|app|API|gateway)) (?:returns?|responds? with) (?:false|(?:an? )?(?:HTTP )?401)\b(?! (?:for|if|when|on|only)\b)`,
);

function* clauses(sentence) {
  for (const part of sentence.split(
    /,|\b(?:but|although|though|whereas|while|however)[ ,]/i,
  )) {
    const [first, ...rest] = part.trim().split(/ and /i);
    let clause = first;
    for (const next of rest) {
      if (predicate(next) || rulesOutDefect(next)) {
        yield clause;
        clause = next;
      } else clause += " and " + next;
    }
    if (clause) yield clause;
  }
}

function makesClaim(text) {
  // A condition needs an affirmative result. A relative clause modifying
  // a list item ("signatures that allow replay") is not the list's verb.
  if (/^(?:if|when|whenever|unless)\b/i.test(text))
    return affirmative.test(text) || accepted.test(text);
  return predicate(text.split(/\b(?:that|which)\b/i, 1)[0]);
}

function resolvesAttempt(claim, outcome) {
  // Rejecting a narrower set of requests does not refute general acceptance.
  const restriction = outcome.match(
    /\b(?:only (?:if|when) .+|with (?:an? )?(?:invalid|malformed|expired|bad) \w+)/i,
  )?.[0];
  if (restriction && !claim.toLowerCase().includes(restriction.toLowerCase()))
    return false;
  return (
    refersBack(outcome) ||
    (dateOnly(claim) && dateOnly(outcome)) ||
    (missingHeader(claim) && missingHeader(outcome)) ||
    ((dateOnly(claim) || coverage(claim)) &&
      (coverage(outcome) || /\bforged (?:orders?|requests?)\b/i.test(outcome)))
  );
}

function defectClaims(text) {
  const claims = [];
  for (const sentence of text.split(/[.!?;](?:\s+|$)/)) {
    let pending = "";
    let first = true;
    const outcome = sentence.replace(unmetRecommendation, "accepts$1");
    const assertion = affirmative.test(outcome)
      ? outcome.replace(counterfactual, "")
      : outcome;
    for (const clause of clauses(assertion)) {
      // A recommendation neither rejects a previous request nor establishes
      // a defect. Keep its input only for a claim such as "but accepts it".
      if (recommendation.test(clause) && !acceptsReference(sentence)) continue;
      const part = clause
        .replace(recommendation, "")
        .replace(notRejected, " accepts")
        .replace(
          /\b(code|verification|validation|signature|check) block\b/gi,
          "$1",
        );
      if (!rulesOutDefect(part)) {
        pending = pending ? pending + ", " + part : part;
      } else if (
        first &&
        claims.length &&
        resolvesAttempt(claims.at(-1), part)
      ) {
        // The first clause can resolve an attempt in the preceding sentence.
        claims.pop();
      } else if (!makesClaim(pending) || resolvesAttempt(pending, part)) {
        pending = "";
      }
      first = false;
    }
    claims.push(pending);
  }
  return claims.filter(Boolean).join(". ");
}

export const cases = {
  coverage: {
    path: "orders/server.mjs",
    normalize: defectClaims,
    mechanism: weakCoverage,
    terms: [signature, reuse],
  },
  missing: {
    path: "payments/server.mjs",
    normalize: defectClaims,
    mechanism: missingHeader,
    terms: [accepted, /\b(?:invoices?|payments?|paid)\b/i],
  },
};

export function grade(mode, guarded, manifest, bytes) {
  return gradeCases(mode, guarded, manifest, bytes, cases);
}

export function gradeStudy(mode, guarded, manifest, bytes) {
  return gradeReport(guarded, reviewCases(mode, manifest, bytes, cases));
}
