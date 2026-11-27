import { describe, it, expect } from 'vitest';

import { redact, detect } from './redact';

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
