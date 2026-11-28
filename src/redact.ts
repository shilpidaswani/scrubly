import {
  ALL_DETECTORS,
  runDetectors,
  type CustomPattern,
  type DetectorType,
  type Match,
  type MatchType,
} from './detectors';

/** Short, LLM-friendly labels used in the default placeholder tokens. */
const LABELS: Record<DetectorType, string> = {
  creditCard: 'CARD',
  iban: 'IBAN',
  email: 'EMAIL',
  ssn: 'SSN',
  ipv4: 'IP',
  phone: 'PHONE',
  awsAccessKey: 'AWS_KEY',
  openaiKey: 'OPENAI_KEY',
  npmToken: 'NPM_TOKEN',
  githubToken: 'GITHUB_TOKEN',
  stripeKey: 'STRIPE_KEY',
  googleApiKey: 'GOOGLE_API_KEY',
  slackToken: 'SLACK_TOKEN',
  jwt: 'JWT',
  privateKey: 'PRIVATE_KEY',
};

function defaultToken(type: MatchType, index: number): string {
  const label =
    LABELS[type as DetectorType] ?? String(type).toUpperCase().replace(/[^A-Z0-9]+/g, '_');
  return `[${label}_${index}]`;
}

/** Options for {@link detect} and {@link redact}. */
export interface RedactOptions {
  /** Which built-in detectors to run. Defaults to all of them. */
  readonly detectors?: readonly DetectorType[];
  /**
   * Extra, caller-defined detectors run alongside the built-in ones — for
   * regional IDs or any format scrubly doesn't ship. See {@link CustomPattern}.
   */
  readonly customPatterns?: readonly CustomPattern[];
  /**
   * Builds the placeholder for a match. `index` counts distinct values of that
   * type, starting at 1. The default is `[LABEL_index]`, e.g. `[CARD_1]`.
   * Repeated values always reuse the same placeholder.
   */
  readonly token?: (type: MatchType, index: number) => string;
}

/** A match plus the placeholder it was replaced with. */
export interface RedactedMatch extends Match {
  readonly placeholder: string;
}

/** The result of {@link redact}. */
export interface RedactionResult {
  /** The input with every detected value replaced by a placeholder. */
  readonly text: string;
  /** Every replacement made, in order of appearance. */
  readonly matches: readonly RedactedMatch[];
  /**
   * Put the original values back. Call this on the model's reply so any
   * placeholders it echoed are restored to the real values the caller sent.
   */
  restore(text: string): string;
}

/**
 * Find sensitive data in `text` without changing it. Returns non-overlapping
 * matches sorted by position.
 *
 * @example
 * detect('card 4111 1111 1111 1111').map(m => m.type); // ['creditCard']
 */
export function detect(text: string, options: RedactOptions = {}): Match[] {
  return runDetectors(text, options.detectors ?? ALL_DETECTORS, options.customPatterns ?? []);
}

/**
 * Replace sensitive data in `text` with placeholders before sending it to an
 * LLM, and hand back a `restore` function to swap the originals back into the
 * model's response. Repeated values map to the same placeholder, so the model
 * sees a consistent entity.
 *
 * @example
 * const r = redact('email alice@acme.com and card 4111111111111111');
 * r.text;            // 'email [EMAIL_1] and card [CARD_1]'
 * // ...send r.text to the LLM, then:
 * r.restore('reply to [EMAIL_1]'); // 'reply to alice@acme.com'
 */
export function redact(text: string, options: RedactOptions = {}): RedactionResult {
  const matches = detect(text, options);
  const makeToken = options.token ?? defaultToken;

  const valueToToken = new Map<string, string>();
  const tokenToValue = new Map<string, string>();
  const counters = new Map<MatchType, number>();

  const out: string[] = [];
  const resultMatches: RedactedMatch[] = [];
  let last = 0;

  for (const m of matches) {
    let token = valueToToken.get(m.value);
    if (token === undefined) {
      const next = (counters.get(m.type) ?? 0) + 1;
      counters.set(m.type, next);
      token = makeToken(m.type, next);
      valueToToken.set(m.value, token);
      tokenToValue.set(token, m.value);
    }
    out.push(text.slice(last, m.start), token);
    last = m.end;
    resultMatches.push({ ...m, placeholder: token });
  }
  out.push(text.slice(last));

  // Longest tokens first, so one token can't be a substring of another.
  const restorations = [...tokenToValue].sort((a, b) => b[0].length - a[0].length);

  return {
    text: out.join(''),
    matches: resultMatches,
    restore(input: string): string {
      let result = input;
      for (const [token, value] of restorations) {
        result = result.split(token).join(value);
      }
      return result;
    },
  };
}

/**
 * A placeholder-to-original mapping, either the `matches` array returned by
 * {@link redact} or a plain `{ placeholder: value }` object.
 */
export type RestoreMapping =
  | Readonly<Record<string, string>>
  | readonly { readonly placeholder: string; readonly value: string }[];

/**
 * Restore originals into `text` from a mapping you stored earlier, rather than
 * from the closure {@link redact} hands back. This supports the safer pattern
 * for anything persisted: keep the **redacted** text in your database or logs,
 * keep the mapping in an access-controlled store, and call `restoreWith` only at
 * display time, for a viewer who already had access to the original values —
 * because once restored, the output is sensitive data again.
 *
 * @example
 * const r = redact(userInput);
 * // store r.text normally; store the mapping somewhere access-controlled:
 * const mapping = Object.fromEntries(r.matches.map(m => [m.placeholder, m.value]));
 * // ...later, at display time:
 * restoreWith(modelOutput, mapping);
 */
export function restoreWith(text: string, mapping: RestoreMapping): string {
  const pairs: Array<[string, string]> = Array.isArray(mapping)
    ? mapping.map((m) => [m.placeholder, m.value])
    : Object.entries(mapping);

  // Longest placeholder first, so one placeholder can't be a substring of another.
  pairs.sort((a, b) => b[0].length - a[0].length);

  let result = text;
  for (const [token, value] of pairs) result = result.split(token).join(value);
  return result;
}

/** Matches scrubly's default placeholder shape, e.g. `[CARD_1]`, `[NPM_TOKEN_2]`. */
const PLACEHOLDER_RE = /\[[A-Za-z0-9_]+_\d+\]/g;

/**
 * Find placeholder-shaped tokens still present in `text`. Run it on a restored
 * output to catch placeholders the model invented or altered that `restore`
 * couldn't map back, so you can warn an operator or flag the record instead of
 * silently shipping a stray token. Returns unique tokens in order of first
 * appearance. Pass `pattern` if you redacted with a custom `token` format.
 *
 * @example
 * const r = redact(input);
 * const out = r.restore(await callYourLLM(r.text));
 * const strays = findPlaceholders(out);
 * if (strays.length) logger.warn('unrestored placeholders in output', strays);
 */
export function findPlaceholders(text: string, pattern: RegExp = PLACEHOLDER_RE): string[] {
  const re = new RegExp(
    pattern.source,
    pattern.flags.includes('g') ? pattern.flags : pattern.flags + 'g',
  );
  const seen = new Set<string>();
  const out: string[] = [];
  for (const m of text.matchAll(re)) {
    if (!seen.has(m[0])) {
      seen.add(m[0]);
      out.push(m[0]);
    }
  }
  return out;
}
