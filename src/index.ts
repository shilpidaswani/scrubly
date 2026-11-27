/**
 * scrubly — detect and redact sensitive data before it reaches an LLM,
 * then restore it in the reply. Zero dependencies, type-safe, with
 * checksum-validated detection of financial identifiers (cards, IBANs).
 */
export { redact, detect } from './redact';
export type { RedactOptions, RedactionResult, RedactedMatch } from './redact';

export { ALL_DETECTORS } from './detectors';
export type { DetectorType, Match } from './detectors';
