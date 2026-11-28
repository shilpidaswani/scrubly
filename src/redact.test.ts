import { describe, it, expect } from 'vitest';

import { redact, detect, restoreWith, findPlaceholders } from './redact';

describe('redact', () => {
  it('replaces each value with a labelled placeholder', () => {
    const r = redact('email alice@acme.com and card 4111111111111111');
    expect(r.text).toBe('email [EMAIL_1] and card [CARD_1]');
  });

  it('round-trips: restore puts the originals back', () => {
    const original = 'wire to DE89370400440532013000 for alice@acme.com';
    const r = redact(original);
    expect(r.text).not.toContain('DE89370400440532013000');
    expect(r.text).not.toContain('alice@acme.com');
    expect(r.restore(r.text)).toBe(original);
  });

  it('restores placeholders the model echoes back in its reply', () => {
    const r = redact('refund alice@acme.com on card 4111111111111111');
    const modelReply = 'Sure — I will refund [EMAIL_1] on [CARD_1].';
    expect(r.restore(modelReply)).toBe('Sure — I will refund alice@acme.com on 4111111111111111.');
  });

  it('maps a repeated value to the same placeholder', () => {
    const r = redact('alice@acme.com cc alice@acme.com');
    expect(r.text).toBe('[EMAIL_1] cc [EMAIL_1]');
    expect(r.matches).toHaveLength(2);
  });

  it('numbers distinct values of the same type separately', () => {
    const r = redact('from a@x.com to b@y.com');
    expect(r.text).toBe('from [EMAIL_1] to [EMAIL_2]');
    expect(r.restore('[EMAIL_2] replied to [EMAIL_1]')).toBe('b@y.com replied to a@x.com');
  });

  it('honours a restricted detector set', () => {
    const r = redact('alice@acme.com card 4111111111111111', { detectors: ['email'] });
    expect(r.text).toBe('[EMAIL_1] card 4111111111111111');
  });

  it('supports a custom token format', () => {
    const r = redact('alice@acme.com', { token: (type, i) => `<<${type}:${i}>>` });
    expect(r.text).toBe('<<email:1>>');
    expect(r.restore(r.text)).toBe('alice@acme.com');
  });

  it('reports accurate positions and placeholders in matches', () => {
    const text = 'id alice@acme.com';
    const r = redact(text);
    const m = r.matches[0]!;
    expect(text.slice(m.start, m.end)).toBe('alice@acme.com');
    expect(m.placeholder).toBe('[EMAIL_1]');
    expect(m.type).toBe('email');
  });

  it('masks a leaked credential so the model never sees it, and can restore it', () => {
    const token = 'npm_' + 'a'.repeat(36);
    const r = redact(`here is my token ${token}, help me debug`);
    expect(r.text).toBe('here is my token [NPM_TOKEN_1], help me debug');
    expect(r.text).not.toContain(token);
    expect(r.restore(r.text)).toContain(token);
  });

  it('can mask irreversibly with a constant token (e.g. XXX)', () => {
    const token = 'ghp_' + 'A'.repeat(36);
    const r = redact(`key: ${token}`, { token: () => 'XXX' });
    expect(r.text).toBe('key: XXX');
    expect(r.text).not.toContain(token);
  });

  it('returns the text unchanged when there is nothing sensitive', () => {
    const clean = 'ship 3 units to the warehouse by Friday';
    const r = redact(clean);
    expect(r.text).toBe(clean);
    expect(r.matches).toEqual([]);
    expect(r.restore('any reply')).toBe('any reply');
  });
});

describe('detect', () => {
  it('finds non-overlapping matches without altering the text', () => {
    const text = 'a@b.com and 192.168.0.1';
    const found = detect(text);
    expect(found.map((m) => m.type).sort()).toEqual(['email', 'ipv4']);
    for (const m of found) expect(text.slice(m.start, m.end)).toBe(m.value);
  });
});

describe('redact with custom patterns', () => {
  it('labels a custom match from its name and round-trips', () => {
    const r = redact('id 35202-1234567-1', {
      customPatterns: [{ name: 'cnic', pattern: /\b\d{5}-\d{7}-\d\b/ }],
    });
    expect(r.text).toBe('id [CNIC_1]');
    expect(r.restore(r.text)).toBe('id 35202-1234567-1');
  });
});

describe('restoreWith', () => {
  it('restores from a stored matches array', () => {
    const r = redact('refund alice@acme.com');
    expect(restoreWith('done for [EMAIL_1]', r.matches)).toBe('done for alice@acme.com');
  });

  it('restores from a plain mapping object', () => {
    const mapping = { '[EMAIL_1]': 'alice@acme.com', '[CARD_1]': '4111111111111111' };
    expect(restoreWith('mailed [EMAIL_1] re [CARD_1]', mapping)).toBe(
      'mailed alice@acme.com re 4111111111111111',
    );
  });

  it('handles placeholders that are substrings of each other', () => {
    const mapping = { '[T_1]': 'ONE', '[T_11]': 'ELEVEN' };
    expect(restoreWith('[T_11] and [T_1]', mapping)).toBe('ELEVEN and ONE');
  });
});

describe('findPlaceholders', () => {
  it('surfaces a placeholder the model invented, after restore', () => {
    const r = redact('card 4111111111111111'); // issues [CARD_1] only
    const out = r.restore('refunded [CARD_1], also check [CARD_2]');
    expect(out).toContain('4111111111111111'); // the issued one was restored
    expect(findPlaceholders(out)).toEqual(['[CARD_2]']); // the invented one is flagged
  });

  it('returns nothing when every placeholder was restored', () => {
    const r = redact('mail a@b.com');
    expect(findPlaceholders(r.restore('done [EMAIL_1]'))).toEqual([]);
  });

  it('dedupes and preserves first-seen order', () => {
    expect(findPlaceholders('[IBAN_2] [CARD_1] [IBAN_2]')).toEqual(['[IBAN_2]', '[CARD_1]']);
  });
});
