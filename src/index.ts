/**
 * scrubly — detect and redact sensitive data before it reaches an LLM,
 * then restore it in the reply. Zero dependencies, type-safe, with
 * checksum-validated detection of financial identifiers (cards, IBANs).
 */
export { redact, detect, restoreWith, findPlaceholders } from './redact';
export type { RedactOptions, RedactionResult, RedactedMatch, RestoreMapping } from './redact';

export { ALL_DETECTORS } from './detectors';
export type { DetectorType, MatchType, CustomPattern, Match } from './detectors';
