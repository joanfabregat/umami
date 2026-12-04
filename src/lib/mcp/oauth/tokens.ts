import crypto from 'node:crypto';
import { hash, secret } from '@/lib/crypto';

/*
 * Opaque credentials. The prefixes must not start with `umami_`, which marks API keys.
 */
export const ACCESS_TOKEN_PREFIX = 'umcp_at_';
export const REFRESH_TOKEN_PREFIX = 'umcp_rt_';
export const AUTHORIZATION_CODE_PREFIX = 'umcp_ac_';
export const CLIENT_SECRET_PREFIX = 'umcp_cs_';
export const CLIENT_ID_PREFIX = 'umcp_client_';

/** Header that proves an API request was dispatched in-process by the MCP endpoint. */
export const MCP_DISPATCH_PROOF_HEADER = 'x-umami-mcp-dispatch';

function random(prefix: string, bytes = 32) {
  return `${prefix}${crypto.randomBytes(bytes).toString('base64url')}`;
}

export const generateAccessToken = () => random(ACCESS_TOKEN_PREFIX);
export const generateRefreshToken = () => random(REFRESH_TOKEN_PREFIX);
export const generateAuthorizationCode = () => random(AUTHORIZATION_CODE_PREFIX);
export const generateClientSecret = () => random(CLIENT_SECRET_PREFIX);
export const generateClientId = () => random(CLIENT_ID_PREFIX, 16);

/** Only hashes of codes, tokens and client secrets are stored. */
export function hashCredential(value: string) {
  return hash(value);
}

export function isMcpOAuthAccessToken(token?: string | null): token is string {
  return typeof token === 'string' && token.startsWith(ACCESS_TOKEN_PREFIX);
}

export function safeEqual(a: string, b: string) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);

  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

export function createDispatchProof(token: string) {
  return crypto.createHmac('sha256', secret()).update(`mcp-dispatch:${token}`).digest('base64url');
}

export function verifyDispatchProof(token: string, proof?: string | null) {
  return !!proof && safeEqual(createDispatchProof(token), proof);
}
