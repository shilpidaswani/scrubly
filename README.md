# scrubly

[![npm version](https://img.shields.io/npm/v/scrubly.svg)](https://www.npmjs.com/package/scrubly)
[![CI](https://github.com/shilpidaswani/scrubly/actions/workflows/ci.yml/badge.svg)](https://github.com/shilpidaswani/scrubly/actions/workflows/ci.yml)
[![downloads](https://img.shields.io/npm/dm/scrubly.svg)](https://www.npmjs.com/package/scrubly)
[![minzipped size](https://img.shields.io/bundlephobia/minzip/scrubly)](https://bundlephobia.com/package/scrubly)
[![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](https://www.npmjs.com/package/scrubly?activeTab=dependencies)
[![license](https://img.shields.io/npm/l/scrubly.svg)](./LICENSE)

Redact sensitive data out of a prompt **before** it reaches an LLM, then put it
back in the model's reply. Zero dependencies, fully typed, and — unlike most
redactors — the financial detectors are **checksum-validated**, so a real card
or IBAN is caught and a random 16-digit order number isn't.

```sh
npm install scrubly
```

## Why

Sending raw user text to a model provider often means leaking emails, card
numbers, IBANs, national IDs, or API keys you didn't mean to share. scrubly
scrubs them locally first, gives the model clean placeholders, and restores the
originals in the response — so the sensitive values never leave your process.

- **Runs entirely locally**, zero dependencies, ESM + CJS, tree-shakeable.
- **Accurate on financial data**: credit cards pass Luhn *and* a network check;
  IBANs pass the ISO 7064 mod-97 checksum. Far fewer false positives than regex.
- **Catches leaked credentials**: npm, GitHub, Stripe, Google, Slack, AWS and
  OpenAI keys, JWTs and PEM private keys, matched by their exact provider shape.
- **Reversible**: repeated values get a stable placeholder, so the model sees a
  consistent entity and `restore()` swaps the real values back into its reply.

### Keys get leaked into prompts by accident

A real one: a secret posted publicly by mistake is enough to get into a system.
The same thing happens quietly every day when someone pastes a log, a `.env`
line, or a stack trace straight into an AI tool — the key rides along into the
prompt. Put scrubly in front of that call and the key becomes a placeholder (or
plain `XXX`) before the model, or its provider's logs, ever see it:

```ts
import { redact } from 'scrubly';

const slip = 'debug this: npm config set //registry.npmjs.org/:_authToken npm_' + 'x'.repeat(36);

// Reversible placeholder (default):
redact(slip).text;
// 'debug this: npm config set //registry.npmjs.org/:_authToken [NPM_TOKEN_1]'

// Or mask it outright, no way back:
redact(slip, { token: () => 'XXX' }).text;
// 'debug this: npm config set //registry.npmjs.org/:_authToken XXX'
```

## Quick start

```ts
import { redact } from 'scrubly';

const r = redact('Email the receipt to alice@acme.com and refund card 4111 1111 1111 1111.');

r.text;
// 'Email the receipt to [EMAIL_1] and refund card [CARD_1].'

// Send r.text to the model, then restore the originals in its reply:
const reply = 'Done — I emailed [EMAIL_1] and refunded [CARD_1].';
r.restore(reply);
// 'Done — I emailed alice@acme.com and refunded 4111 1111 1111 1111.'
```

Wrapping a model call:

```ts
const safe = redact(userInput);
const reply = await callYourLLM(safe.text);
return safe.restore(reply);
```

## What it detects

| Detector | Matches | Validated |
| --- | --- | --- |
| `creditCard` | 13–19 digit card numbers (with/without spaces or dashes) | Luhn + network IIN |
| `iban` | IBANs, compact or in blocks of four | ISO 7064 mod-97 |
| `email` | email addresses | — |
| `ssn` | US Social Security numbers | area/group/serial rules |
| `ipv4` | IPv4 addresses | octet range |
| `phone` | E.164 (`+…`) and NANP (`xxx-xxx-xxxx`) numbers | — |
| `awsAccessKey` | AWS access key IDs (`AKIA…`/`ASIA…`) | prefix + length |
| `openaiKey` | OpenAI-style keys (`sk-…`, `sk-proj-…`) | prefix + length |
| `npmToken` | npm access tokens (`npm_…`) | prefix + length |
| `githubToken` | GitHub tokens, classic (`ghp_…`) and fine-grained (`github_pat_…`) | prefix + length |
| `stripeKey` | Stripe secret/restricted/publishable keys (`sk_live_…`, `rk_test_…`) | prefix + length |
| `googleApiKey` | Google API keys (`AIza…`) | prefix + length |
| `slackToken` | Slack tokens (`xoxb-…`, `xoxp-…`) | prefix + length |
| `jwt` | JSON Web Tokens (three base64url segments) | structure |
| `privateKey` | PEM private-key blocks (RSA/EC/OpenSSH/…) | begin/end markers |

## API

### `redact(text, options?) → RedactionResult`

Replaces every detected value with a placeholder.

- `text: string` — the redacted text.
- `matches: RedactedMatch[]` — each `{ type, value, start, end, placeholder }`.
- `restore(text): string` — swaps originals back wherever a placeholder appears.

`options`:

- `detectors?: DetectorType[]` — which detectors to run (default: all).
- `token?: (type, index) => string` — custom placeholder format. Default
  `[LABEL_index]`, e.g. `[CARD_1]`. Repeated values reuse the same placeholder.

### `detect(text, options?) → Match[]`

Finds sensitive data without changing the text — handy for logging or alerting.
Returns non-overlapping matches sorted by position.

### `ALL_DETECTORS`

The list of every `DetectorType`, in overlap-resolution priority order.

## Notes & limits

- Detection is pattern + checksum based, not AI — it's fast and deterministic,
  but it won't catch sensitive data that has no recognizable shape (e.g. a name
  or a free-text address). Treat it as a strong first layer, not a guarantee.
- IBANs are detected in compact form or in blocks of four; other spacings may be
  missed.
- Placeholders are plain ASCII (`[CARD_1]`) so models echo them back intact for
  `restore()`.

## License

[MIT](./LICENSE)
