import { describe, it, expect } from 'vitest';

import { detect } from './redact';
import type { DetectorType } from './detectors';

function types(text: string, only?: DetectorType[]): DetectorType[] {
  return detect(text, only ? { detectors: only } : undefined).map((m) => m.type);
}

describe('creditCard', () => {
  it('detects valid numbers across networks, with or without separators', () => {
    expect(types('pay 4111111111111111', ['creditCard'])).toEqual(['creditCard']);
    expect(types('pay 4111 1111 1111 1111', ['creditCard'])).toEqual(['creditCard']);
    expect(types('pay 5555-5555-5555-4444', ['creditCard'])).toEqual(['creditCard']);
    expect(types('amex 378282246310005', ['creditCard'])).toEqual(['creditCard']);
    expect(types('disc 6011111111111117', ['creditCard'])).toEqual(['creditCard']);
  });

  it('keeps the original formatting in the matched value', () => {
    const [m] = detect('card: 4111 1111 1111 1111', { detectors: ['creditCard'] });
    expect(m!.value).toBe('4111 1111 1111 1111');
  });

  it('rejects numbers that fail the Luhn check', () => {
    expect(types('4111111111111112', ['creditCard'])).toEqual([]);
  });

  it('does not flag a short digit run', () => {
    expect(types('ref 12345678', ['creditCard'])).toEqual([]);
  });
});

describe('iban', () => {
  it('detects valid IBANs, including alphanumeric accounts', () => {
    expect(types('to DE89370400440532013000', ['iban'])).toEqual(['iban']);
    expect(types('to GB29NWBK60161331926819', ['iban'])).toEqual(['iban']);
    expect(types('to BY13NBRB3600900000002Z00AB00', ['iban'])).toEqual(['iban']);
  });

  it('detects the grouped (blocks-of-four) format without eating following words', () => {
    const [m] = detect('send DE89 3704 0044 0532 0130 00 for the invoice', { detectors: ['iban'] });
    expect(m!.value).toBe('DE89 3704 0044 0532 0130 00');
  });

  it('rejects an IBAN with a broken checksum', () => {
    expect(types('to DE89370400440532013001', ['iban'])).toEqual([]);
  });
});

describe('email', () => {
  it('detects an address', () => {
    const [m] = detect('reach alice@acme.co.uk please', { detectors: ['email'] });
    expect(m!.value).toBe('alice@acme.co.uk');
  });
});

describe('ssn', () => {
  it('detects a well-formed SSN', () => {
    expect(types('ssn 123-45-6789', ['ssn'])).toEqual(['ssn']);
    expect(types('ssn 123 45 6789', ['ssn'])).toEqual(['ssn']);
  });

  it('rejects invalid area numbers (000, 666, 900+)', () => {
    expect(types('000-45-6789', ['ssn'])).toEqual([]);
    expect(types('666-45-6789', ['ssn'])).toEqual([]);
    expect(types('900-45-6789', ['ssn'])).toEqual([]);
  });
});

describe('ipv4', () => {
  it('detects a valid address and rejects out-of-range octets', () => {
    expect(types('host 192.168.1.1', ['ipv4'])).toEqual(['ipv4']);
    expect(types('host 999.1.1.1', ['ipv4'])).toEqual([]);
  });
});

describe('phone', () => {
  it('detects E.164 and NANP formats', () => {
    expect(types('call +14155552671', ['phone'])).toEqual(['phone']);
    expect(types('call 415-555-2671', ['phone'])).toEqual(['phone']);
  });
});

describe('secrets', () => {
  it('detects AWS access keys and OpenAI keys', () => {
    expect(types('AKIAIOSFODNN7EXAMPLE', ['awsAccessKey'])).toEqual(['awsAccessKey']);
    expect(types('key sk-abcdefghijklmnopqrstuvwxyz0123', ['openaiKey'])).toEqual(['openaiKey']);
  });
});

describe('no false positives on ordinary text', () => {
  it('leaves plain prose alone', () => {
    expect(detect('The meeting is at 3pm in room 42 on the 2nd floor.')).toEqual([]);
  });
});
