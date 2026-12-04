import { expect, test } from 'vitest';
import { createS256Challenge, isValidCodeChallenge, verifyPkce } from './pkce';

// RFC 7636 appendix B.
const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const challenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

test('computes the RFC 7636 S256 example', () => {
  expect(createS256Challenge(verifier)).toBe(challenge);
});

test('verifies a matching verifier', () => {
  expect(verifyPkce(verifier, challenge)).toBe(true);
});

test.each([
  ['wrong verifier', `${verifier.slice(0, -1)}A`],
  ['too short', 'abc'],
  ['invalid characters', `${verifier}!`],
  ['missing', undefined],
  ['plain (verifier equals challenge)', challenge],
])('rejects %s', (_name, value) => {
  expect(verifyPkce(value, challenge)).toBe(false);
});

test('validates challenge format', () => {
  expect(isValidCodeChallenge(challenge)).toBe(true);
  expect(isValidCodeChallenge('short')).toBe(false);
  expect(isValidCodeChallenge(null)).toBe(false);
});
