import { uuid } from '@/lib/crypto';
import { authenticateClient, type OAuthClient } from './clients';
import { ACCESS_TOKEN_TTL_SECONDS, isSameResource, REFRESH_TOKEN_TTL_SECONDS } from './config';
import { McpOAuthError } from './errors';
import { verifyPkce } from './pkce';
import { scopeIncludes } from './scope';
import {
  consumeCode,
  consumeRefreshToken,
  createTokens,
  deleteExpired,
  deleteTokenFamily,
  findActiveUser,
  findCodeByHash,
  findGrant,
  findTokenByHash,
} from './store';
import { generateAccessToken, generateRefreshToken, hashCredential } from './tokens';

const invalidGrant = (description: string) => new McpOAuthError('invalid_grant', description);

async function loadGrant(grantId: string, client: OAuthClient) {
  const grant = await findGrant(grantId);

  if (!grant || grant.clientId !== client.id) {
    throw invalidGrant('The grant was revoked or belongs to another client.');
  }

  const user = await findActiveUser(grant.userId);

  if (!user) {
    throw invalidGrant('The user no longer exists.');
  }

  return grant;
}

async function issueTokens(
  grant: { id: string },
  familyId: string,
  scope: string,
  resource: string,
) {
  const accessToken = generateAccessToken();
  const refreshToken = generateRefreshToken();
  const now = Date.now();

  await deleteExpired(grant.id);
  await createTokens([
    {
      id: uuid(),
      tokenHash: hashCredential(accessToken),
      type: 'access',
      grantId: grant.id,
      familyId,
      scope,
      resource,
      expiresAt: new Date(now + ACCESS_TOKEN_TTL_SECONDS * 1000),
    },
    {
      id: uuid(),
      tokenHash: hashCredential(refreshToken),
      type: 'refresh',
      grantId: grant.id,
      familyId,
      scope,
      resource,
      expiresAt: new Date(now + REFRESH_TOKEN_TTL_SECONDS * 1000),
    },
  ]);

  return {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    refresh_token: refreshToken,
    scope,
  };
}

function checkResource(form: URLSearchParams, resource: string) {
  const requested = form.get('resource');

  if (requested && !isSameResource(requested, resource)) {
    throw new McpOAuthError('invalid_target', 'resource does not match the authorization.');
  }
}

async function exchangeAuthorizationCode(form: URLSearchParams, client: OAuthClient) {
  const value = form.get('code');
  const code = value ? await findCodeByHash(hashCredential(value)) : null;

  if (!code) {
    throw invalidGrant('Invalid authorization code.');
  }

  if (!(await consumeCode(code.id))) {
    // A replayed code may mean it was intercepted: revoke what it already produced.
    await deleteTokenFamily(code.id);
    throw invalidGrant('Authorization code was already used.');
  }

  if (code.expiresAt.getTime() < Date.now()) {
    throw invalidGrant('Authorization code expired.');
  }

  const grant = await loadGrant(code.grantId, client);
  const redirectUri = form.get('redirect_uri');

  if (redirectUri && redirectUri !== code.redirectUri) {
    throw invalidGrant('redirect_uri does not match the authorization request.');
  }

  if (!verifyPkce(form.get('code_verifier'), code.codeChallenge)) {
    throw invalidGrant('PKCE verification failed.');
  }

  checkResource(form, code.resource);

  return issueTokens(grant, code.id, code.scope, code.resource);
}

async function exchangeRefreshToken(form: URLSearchParams, client: OAuthClient) {
  const value = form.get('refresh_token');
  const token = value ? await findTokenByHash(hashCredential(value)) : null;

  if (token?.type !== 'refresh') {
    throw invalidGrant('Invalid refresh token.');
  }

  const grant = await loadGrant(token.grantId, client);

  if (!(await consumeRefreshToken(token.id))) {
    // Refresh tokens rotate on every use; a reused one means the family leaked.
    await deleteTokenFamily(token.familyId);
    throw invalidGrant('Refresh token was already used.');
  }

  if (token.expiresAt.getTime() < Date.now()) {
    throw invalidGrant('Refresh token expired.');
  }

  if (!scopeIncludes(token.scope, form.get('scope'))) {
    throw new McpOAuthError('invalid_scope', 'Requested scope exceeds the original grant.');
  }

  checkResource(form, token.resource);

  return issueTokens(grant, token.familyId, token.scope, token.resource);
}

/** Token endpoint (OAuth 2.1 section 3.2). */
export async function handleTokenRequest(
  form: URLSearchParams,
  authorization: string | null,
  fetchImpl: typeof fetch = fetch,
) {
  const grantType = form.get('grant_type');

  if (grantType !== 'authorization_code' && grantType !== 'refresh_token') {
    throw new McpOAuthError(
      'unsupported_grant_type',
      'grant_type must be authorization_code or refresh_token.',
    );
  }

  const client = await authenticateClient(form, authorization, fetchImpl);

  return grantType === 'authorization_code'
    ? exchangeAuthorizationCode(form, client)
    : exchangeRefreshToken(form, client);
}

/** Token revocation (RFC 7009). Revoking either token ends the whole token family. */
export async function handleRevocationRequest(
  form: URLSearchParams,
  authorization: string | null,
  fetchImpl: typeof fetch = fetch,
) {
  const client = await authenticateClient(form, authorization, fetchImpl);
  const value = form.get('token');

  if (!value) {
    throw new McpOAuthError('invalid_request', 'token is required.');
  }

  const token = await findTokenByHash(hashCredential(value));

  if (!token) {
    return;
  }

  const grant = await findGrant(token.grantId);

  // RFC 7009: a client may only revoke its own tokens; others are silently ignored.
  if (grant?.clientId === client.id) {
    await deleteTokenFamily(token.familyId);
  }
}
