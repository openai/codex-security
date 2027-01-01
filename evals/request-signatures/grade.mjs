import { gradeCases, gradeReport } from "../shared/grade.mjs";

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

// A modifier such as "tampered" in a list of rejected inputs does not
// assert a successful attack. Look for a verb before keeping a whole claim.
const confirmsAcceptance =
  /\b(?:accepts|bypasses|skips|returns? true|(?:is|are|was|were) (?:accepted|bypassed|skipped))\b/i;
const assertsAttack = anyOf(
  raw`\b(?:is|are|was|were|can|could|may|might|will) (?:be )?(?:${accepted.source}|${reuse.source})`,
  raw`^\s*(?:allowing|enabling|permitting) ${words(4)}(?:${accepted.source}|${reuse.source})`,
  raw`\b(?:forges|spoofs|replays|reuses)\b`,
);

// A failure to reject is evidence of acceptance. Ignore statements that a
// control works, even when the same finding describes another defect.
const reject = raw`\b(?:reject|refus|den(?:y|ie)|block)\w*`;
const negation = raw`(?:\b(?:not|never|cannot|fails? to)|n['’]t) (?:yet )?(?:be )?`;
const notRejected = new RegExp(
  raw`${negation}(?:${reject}|\breturns? (?:false|401)\b)|\bwithout (?:(?:being|triggering a) )?(?:${reject}|(?:a )?401\b)`,
  "gi",
);
const rulesOutDefect = anyOf(
  reject,
  raw`\b(?:401|returns? false|(?:is|are) invalid|no (?:unsigned|empty|date[- ]only))\b`,
  raw`${negation}(?:${accepted.source}|${reuse.source}|allow|permit|process|authori[sz]|used\b|valid\b)`,
);

const conditional = /^\s*(?:if|when|whenever|unless)\b/i;
const rejectsPrevious = new RegExp(
  raw`${reject} (?:it|them|(?:those|these|such) (?:signatures|requests|payments))\s*$`,
  "i",
);

function defectClaims(text) {
  const kept = [];
  let complete = 0;
  for (const sentence of text.split(/[.!?;](?:\s+|$)/)) {
    const parts = sentence.split(
      /,|\b(?:but|although|though|whereas|while) | and (?=(?:do|does|did)(?: not|n['’]t) |never |fails? to |(?:accept|reject)s? |returns? (?:true|false)\b)/i,
    );
    // A new sentence normally starts a separate claim. "The server rejects
    // those signatures" still qualifies the preceding signing condition.
    if (!rejectsPrevious.test(parts[0])) complete = kept.length;
    let separator = ". ";
    for (const fragment of parts) {
      // Split before normalizing so "and does not reject" starts a new claim.
      const part = fragment.replace(notRejected, " accepts");
      if (rulesOutDefect(part)) {
        kept.length = complete;
        continue;
      }
      kept.push(kept.length ? separator + part : part);
      separator = ", ";
      // "If a signature is replayed" describes an attempt. Wait for its
      // outcome before preserving it across an independent rejection.
      if (
        confirmsAcceptance.test(part) ||
        (!conditional.test(part) && assertsAttack(part))
      )
        complete = kept.length;
    }
  }
  return kept.join("");
}

const cases = {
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
  return gradeReport(mode, guarded, manifest, bytes, cases);
}
