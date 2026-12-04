import crypto from 'node:crypto';
import { safeEqual } from './tokens';

const VERIFIER_PATTERN = /^[A-Za-z0-9\-._~]{43,128}$/;
const S256_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function isValidCodeChallenge(challenge: unknown): challenge is string {
  return typeof challenge === 'string' && S256_CHALLENGE_PATTERN.test(challenge);
}

export function createS256Challenge(verifier: string) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

/** PKCE with S256 only (RFC 7636); `plain` is never accepted. */
export function verifyPkce(verifier: unknown, challenge: string) {
  if (typeof verifier !== 'string' || !VERIFIER_PATTERN.test(verifier)) {
    return false;
  }

  return safeEqual(createS256Challenge(verifier), challenge);
}
