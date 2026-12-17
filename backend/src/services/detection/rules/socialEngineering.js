// Social-engineering rules R-SE-001..006 (scoring-and-rules.md §5.5). R-SE-001..005: phrase matching on subject
// and text body. R-SE-006 (Phase 8, finding D-03): the subject used hidden text-direction characters.

function normalize(text) {
  return String(text ?? '')
    .toLowerCase()
    .replace(/[‘’ʼ]/g, "'")
    .replace(/\s+/g, ' ');
}

/** Unique phrases that match, in the order they appear in the patterns. */
function matchPhrases(text, patterns) {
  const found = [];
  for (const p of patterns) {
    const m = p.exec(text);
    if (m && !found.includes(m[0])) found.push(m[0]);
  }
  return found;
}

const URGENCY = [/\burgent\b/, /\bimmediately\b/, /\bwithin \d+ hours?\b/, /\baccount will be suspended\b/, /\btoday\b/];
const CREDENTIALS = [/verify your identity/, /enter your password/, /confirm your login/];
const FINANCE = [/\bwire\b/, /\binvoice\b/, /\bbank details\b/, /\bgift card\b/, /\bpayment overdue\b/];
const SECRECY = [/keep this between us/, /do not tell anyone/, /don't call to confirm/];
const REDIRECT_VERB_FIRST = /\b(update|change|new|modify)\b[^.\n]{0,40}?\b(bank details|account number|iban|payment destination)\b/;
const REDIRECT_OBJECT_FIRST = /\b(bank details|iban|account number)\b[^.\n]{0,20}?\b(changed|updated)\b/;

function phraseRule(id, name, severity, description, patterns, key) {
  return {
    id,
    name,
    category: 'socialEngineering',
    severity,
    description,
    evaluate({ parsed }) {
      const text = normalize(`${parsed.subject ?? ''}\n${parsed.textBody ?? ''}`);
      const matched = matchPhrases(text, patterns);
      return matched.length ? { [key]: matched } : null;
    }
  };
}

export const socialEngineeringRules = [
  phraseRule('R-SE-001', 'Urgency language', 'low', 'Pressure to act quickly.', URGENCY, 'matchedPhrases'),
  phraseRule('R-SE-002', 'Credential-request language', 'low', 'Asks the reader to verify identity or enter a password.', CREDENTIALS, 'matchedPhrases'),
  phraseRule('R-SE-003', 'Financial, invoice, or gift-card keywords', 'low', 'Mentions money movement or gift cards.', FINANCE, 'matchedPhrases'),
  {
    id: 'R-SE-004',
    name: 'Payment-redirection request',
    category: 'socialEngineering',
    severity: 'medium',
    description: 'Asks the reader to change where payments go (bank details, account number, IBAN).',
    evaluate({ parsed }) {
      const text = normalize(`${parsed.subject ?? ''}\n${parsed.textBody ?? ''}`);
      const first = REDIRECT_VERB_FIRST.exec(text);
      if (first) return { matchedPhrase: first[0], verb: first[1], object: first[2] };
      const second = REDIRECT_OBJECT_FIRST.exec(text);
      if (second) return { matchedPhrase: second[0], verb: second[2], object: second[1] };
      return null;
    }
  },
  phraseRule('R-SE-005', 'Secrecy or bypass instruction', 'low', 'Asks the reader to keep the request secret or skip checks.', SECRECY, 'matchedPhrases'),
  {
    id: 'R-SE-006',
    name: 'Unicode bidi override used to disguise the subject',
    category: 'socialEngineering',
    severity: 'medium',
    description: 'The subject contained hidden text-direction characters that make text display in a different order than it is written. The characters were removed; the subject shown is the real one.',
    evaluate({ parsed }) {
      return parsed.subjectHadBidiOverride === true
        ? { field: 'subject', note: 'Unicode bidi override used to disguise text' }
        : null;
    }
  }
];
