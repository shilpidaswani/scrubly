/**
 * Detectors find spans of sensitive data in text. The financial ones
 * (`creditCard`, `iban`) are checksum-validated — a candidate is only reported
 * if it passes Luhn / ISO 7064 mod-97 — which keeps false positives low, the
 * part most naive redactors get wrong.
 */
export type DetectorType =
  | 'creditCard'
  | 'iban'
  | 'email'
  | 'ssn'
  | 'ipv4'
  | 'phone'
  | 'awsAccessKey'
  | 'openaiKey';

/** A single detected span of sensitive data. */
export interface Match {
  readonly type: DetectorType;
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
  type: DetectorType,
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

const DETECTOR_FNS: Record<DetectorType, (text: string) => Match[]> = {
  creditCard: detectCreditCard,
  iban: detectIban,
  email: detectEmail,
  ssn: detectSsn,
  ipv4: detectIpv4,
  phone: detectPhone,
  awsAccessKey: detectAwsKey,
  openaiKey: detectOpenaiKey,
};

/** Every detector, in overlap-resolution priority order (earlier = preferred). */
export const ALL_DETECTORS: readonly DetectorType[] = [
  'iban',
  'creditCard',
  'awsAccessKey',
  'openaiKey',
  'ssn',
  'email',
  'ipv4',
  'phone',
];

const PRIORITY = new Map(ALL_DETECTORS.map((t, i) => [t, i]));

/**
 * Run the chosen detectors and return non-overlapping matches sorted by
 * position. Where spans overlap, the longer one wins; ties break by detector
 * priority (IBAN and card numbers before the looser patterns).
 */
export function runDetectors(text: string, which: readonly DetectorType[]): Match[] {
  const all: Match[] = [];
  for (const type of which) all.push(...DETECTOR_FNS[type](text));

  all.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return (PRIORITY.get(a.type) ?? 0) - (PRIORITY.get(b.type) ?? 0);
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
