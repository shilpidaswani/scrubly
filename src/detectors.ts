/**
 * Detectors find spans of sensitive data in text. The financial ones
 * (`creditCard`, `iban`) are checksum-validated — a candidate is only reported
 * if it passes Luhn / ISO 7064 mod-97 — which keeps false positives low, the
 * part most naive redactors get wrong.
 *
 * The credential detectors (`npmToken`, `githubToken`, `stripeKey`,
 * `googleApiKey`, `slackToken`, `awsAccessKey`, `openaiKey`, `jwt`,
 * `privateKey`) match the fixed, distinctive shapes each provider issues
 * (e.g. `npm_…`, `ghp_…`, `sk_live_…`), so a key pasted into a prompt by
 * mistake is caught before it ever reaches the model.
 */
export type DetectorType =
  | 'creditCard'
  | 'iban'
  | 'email'
  | 'ssn'
  | 'ipv4'
  | 'phone'
  | 'awsAccessKey'
  | 'openaiKey'
  | 'npmToken'
  | 'githubToken'
  | 'stripeKey'
  | 'googleApiKey'
  | 'slackToken'
  | 'jwt'
  | 'privateKey';

/**
 * The `type` on a {@link Match}: one of the built-in {@link DetectorType}s, or
 * the `name` of a {@link CustomPattern}. The `string` branch keeps arbitrary
 * custom names assignable while preserving autocomplete for the built-ins.
 */
export type MatchType = DetectorType | (string & {});

/**
 * A user-supplied detector. Lets callers catch formats scrubly doesn't ship —
 * regional IDs, internal account numbers, anything with a recognizable shape —
 * without waiting for a new release.
 */
export interface CustomPattern {
  /**
   * Identifier for this pattern. Becomes the match `type` and, by default, the
   * placeholder label (upper-cased), e.g. `name: 'cnic'` → `[CNIC_1]`. Keep it
   * distinct from the built-in {@link DetectorType} names.
   */
  readonly name: string;
  /** The regular expression to match. The `g` flag is added if missing. */
  readonly pattern: RegExp;
  /**
   * Optional extra check applied to each raw match; return `true` to accept it.
   * Use it for a checksum or format rule so the pattern isn't a blunt instrument.
   */
  readonly validate?: (value: string) => boolean;
}

/** A single detected span of sensitive data. */
export interface Match {
  readonly type: MatchType;
  /** The exact substring that was matched, as it appears in the input. */
  readonly value: string;
  /** Start index in the input (inclusive). */
  readonly start: number;
  /** End index in the input (exclusive). */
  readonly end: number;
}

// --- validators -------------------------------------------------------------

/** Luhn (mod-10) checksum, used by card numbers. */
function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** Whether the digits fall in a known card-network IIN range of a valid length. */
function isCardNetwork(d: string): boolean {
  const len = d.length;
  const p4 = Number(d.slice(0, 4));
  if (d[0] === '4' && (len === 13 || len === 16 || len === 19)) return true; // Visa
  if (len === 16 && (/^5[1-5]/.test(d) || (p4 >= 2221 && p4 <= 2720))) return true; // Mastercard
  if (len === 15 && /^3[47]/.test(d)) return true; // Amex
  if ((len === 16 || len === 19) && (/^6011/.test(d) || /^65/.test(d) || /^64[4-9]/.test(d)))
    return true; // Discover
  if ((len === 14 || len === 16) && /^3(?:0[0-5]|[68])/.test(d)) return true; // Diners
  if (len >= 16 && len <= 19 && /^35(?:2[89]|[3-8]\d)/.test(d)) return true; // JCB
  if (len >= 16 && len <= 19 && /^62/.test(d)) return true; // UnionPay
  return false;
}

/** ISO 7064 mod-97-10 checksum for an IBAN in compact uppercase form. */
function ibanMod97(compact: string): boolean {
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged[i] as string;
    const code = ch >= 'A' && ch <= 'Z' ? (ch.charCodeAt(0) - 55).toString() : ch;
    for (let j = 0; j < code.length; j++) {
      remainder = (remainder * 10 + (code.charCodeAt(j) - 48)) % 97;
    }
  }
  return remainder === 1;
}

// --- scanning ---------------------------------------------------------------

function scan(
  text: string,
  re: RegExp,
  type: MatchType,
  accept?: (raw: string) => boolean,
): Match[] {
  const out: Match[] = [];
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const raw = m[0];
    if (raw.length === 0) {
      re.lastIndex++;
      continue;
    }
    if (!accept || accept(raw)) {
      out.push({ type, value: raw, start: m.index, end: m.index + raw.length });
    }
  }
  return out;
}

// Run a user-supplied pattern. The regex is cloned (with a `g` flag) so the
// caller's own RegExp object and its `lastIndex` are never mutated.
function scanCustom(text: string, cp: CustomPattern): Match[] {
  const flags = cp.pattern.flags.includes('g') ? cp.pattern.flags : cp.pattern.flags + 'g';
  const re = new RegExp(cp.pattern.source, flags);
  return scan(text, re, cp.name, cp.validate);
}

// --- individual detectors ---------------------------------------------------

const detectCreditCard = (t: string): Match[] =>
  scan(t, /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g, 'creditCard', (raw) => {
    const d = raw.replace(/[^0-9]/g, '');
    return d.length >= 13 && d.length <= 19 && luhn(d) && isCardNetwork(d);
  });

const ibanAccept = (raw: string): boolean => {
  const c = raw.replace(/\s/g, '').toUpperCase();
  return c.length >= 15 && c.length <= 34 && ibanMod97(c);
};

const detectIban = (t: string): Match[] => [
  // Compact form, e.g. DE89370400440532013000
  ...scan(t, /(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}(?![A-Za-z0-9])/g, 'iban', ibanAccept),
  // Grouped form (blocks of four), e.g. DE89 3704 0044 0532 0130 00
  ...scan(
    t,
    /(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?: [A-Za-z0-9]{4}){2,7}(?: [A-Za-z0-9]{1,4})?(?![A-Za-z0-9])/g,
    'iban',
    ibanAccept,
  ),
];

const detectEmail = (t: string): Match[] =>
  scan(t, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, 'email');

const detectSsn = (t: string): Match[] =>
  scan(t, /\b(?!000|666|9\d{2})\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}\b/g, 'ssn');

const detectIpv4 = (t: string): Match[] =>
  scan(t, /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, 'ipv4');

const detectPhone = (t: string): Match[] => [
  ...scan(t, /(?<![\d+])\+\d(?:[ -]?\d){7,14}(?!\d)/g, 'phone'), // E.164 / international
  ...scan(t, /(?<!\d)\d{3}[-\s]\d{3}[-\s]\d{4}(?!\d)/g, 'phone'), // NANP xxx-xxx-xxxx
];

const detectAwsKey = (t: string): Match[] =>
  scan(t, /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 'awsAccessKey');

const detectOpenaiKey = (t: string): Match[] =>
  scan(t, /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g, 'openaiKey');

// npm access tokens: `npm_` followed by 36 base-62 characters.
const detectNpmToken = (t: string): Match[] =>
  scan(t, /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g, 'npmToken');

// GitHub personal access tokens: classic (`ghp_`, `gho_`, `ghu_`, `ghs_`,
// `ghr_` + 36 chars) and fine-grained (`github_pat_` + an underscore body).
const detectGithubToken = (t: string): Match[] => [
  ...scan(t, /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g, 'githubToken'),
  ...scan(t, /(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{30,}(?![A-Za-z0-9])/g, 'githubToken'),
];

// Stripe secret/restricted/publishable keys: e.g. `sk_live_…`, `rk_test_…`.
const detectStripeKey = (t: string): Match[] =>
  scan(t, /(?<![A-Za-z0-9])(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}(?![A-Za-z0-9])/g, 'stripeKey');

// Google API keys: `AIza` followed by 35 URL-safe characters.
const detectGoogleApiKey = (t: string): Match[] =>
  scan(t, /(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g, 'googleApiKey');

// Slack tokens: `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` + the token body.
const detectSlackToken = (t: string): Match[] =>
  scan(t, /(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])/g, 'slackToken');

// JSON Web Tokens: three base64url segments; header and payload both start `eyJ`.
const detectJwt = (t: string): Match[] =>
  scan(t, /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}/g, 'jwt');

// PEM private-key blocks (RSA/EC/OPENSSH/…), header through footer.
const detectPrivateKey = (t: string): Match[] =>
  scan(
    t,
    /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g,
    'privateKey',
  );

const DETECTOR_FNS: Record<DetectorType, (text: string) => Match[]> = {
  creditCard: detectCreditCard,
  iban: detectIban,
  email: detectEmail,
  ssn: detectSsn,
  ipv4: detectIpv4,
  phone: detectPhone,
  awsAccessKey: detectAwsKey,
  openaiKey: detectOpenaiKey,
  npmToken: detectNpmToken,
  githubToken: detectGithubToken,
  stripeKey: detectStripeKey,
  googleApiKey: detectGoogleApiKey,
  slackToken: detectSlackToken,
  jwt: detectJwt,
  privateKey: detectPrivateKey,
};

/**
 * Every detector, in overlap-resolution priority order (earlier = preferred).
 * The most specific / longest shapes (PEM blocks, JWTs, checksum-validated
 * financial numbers, prefixed credentials) come before the looser patterns
 * (email, IP, phone) so a credential is never chopped up by a weaker match.
 */
export const ALL_DETECTORS: readonly DetectorType[] = [
  'privateKey',
  'jwt',
  'iban',
  'creditCard',
  'githubToken',
  'npmToken',
  'stripeKey',
  'googleApiKey',
  'slackToken',
  'awsAccessKey',
  'openaiKey',
  'ssn',
  'email',
  'ipv4',
  'phone',
];

const PRIORITY = new Map(ALL_DETECTORS.map((t, i) => [t, i]));

/**
 * Run the chosen detectors (plus any custom patterns) and return non-overlapping
 * matches sorted by position. Where spans overlap, the longer one wins; ties
 * break by priority — custom patterns first (they're explicit caller intent),
 * then IBAN and card numbers before the looser built-in patterns.
 */
export function runDetectors(
  text: string,
  which: readonly DetectorType[],
  customPatterns: readonly CustomPattern[] = [],
): Match[] {
  const all: Match[] = [];
  for (const type of which) all.push(...DETECTOR_FNS[type](text));
  for (const cp of customPatterns) all.push(...scanCustom(text, cp));

  const customNames = new Set(customPatterns.map((c) => c.name));
  const rank = (type: MatchType): number =>
    customNames.has(type as string) ? -1 : (PRIORITY.get(type as DetectorType) ?? 0);

  all.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return rank(a.type) - rank(b.type);
  });

  const accepted: Match[] = [];
  let lastEnd = -1;
  for (const m of all) {
    if (m.start >= lastEnd) {
      accepted.push(m);
      lastEnd = m.end;
    }
  }
  return accepted;
}
