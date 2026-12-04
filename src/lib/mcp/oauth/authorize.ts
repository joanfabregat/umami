import { hash, secret, uuid } from '@/lib/crypto';
import { createSecureToken, parseSecureToken } from '@/lib/jwt';
import { getClient, type OAuthClient, resolveRedirectUri } from './clients';
import {
  AUTHORIZATION_CODE_TTL_SECONDS,
  CONSENT_TICKET_TTL_SECONDS,
  isSameResource,
  normalizeResource,
} from './config';
import { McpOAuthError } from './errors';
import { isValidCodeChallenge } from './pkce';
import { resolveScope } from './scope';
import { createCode, upsertGrant } from './store';
import { generateAuthorizationCode, hashCredential } from './tokens';

const CONSENT_TICKET_TYPE = 'mcp-oauth-consent';

export interface AuthorizationRequest {
  client: OAuthClient;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  scope: string;
  resource: string;
}

/**
 * A failed authorization request. With `redirectUri` set, the error goes back to the client
 * (RFC 6749 section 4.1.2.1); without it, the redirect target cannot be trusted and the error
 * is shown to the user instead.
 */
export class AuthorizationError extends McpOAuthError {
  constructor(
    error: string,
    description: string,
    readonly redirectUri?: string,
    readonly state?: string | null,
  ) {
    super(error, description);
  }
}

export function buildRedirect(
  redirectUri: string,
  params: Record<string, string | null | undefined>,
) {
  const url = new URL(redirectUri);

  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null) {
      url.searchParams.set(key, value);
    }
  }

  return url.href;
}

/** Validates an authorization request (OAuth 2.1 section 4.1.1, MCP authorization). */
export async function validateAuthorizationRequest(
  params: URLSearchParams,
  resourceUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<AuthorizationRequest> {
  let client: OAuthClient;

  try {
    client = await getClient(params.get('client_id'), fetchImpl);
  } catch (error) {
    throw new AuthorizationError(
      'invalid_client',
      error instanceof Error ? error.message : 'Unknown client.',
    );
  }

  const requestedRedirect = params.get('redirect_uri');
  const redirectUri =
    resolveRedirectUri(client, requestedRedirect) ??
    // OAuth 2.1 lets a client with exactly one redirect URI omit it.
    (!requestedRedirect && client.redirectUris.length === 1
      ? resolveRedirectUri(client, client.redirectUris[0])
      : null);

  if (!redirectUri) {
    throw new AuthorizationError(
      'invalid_request',
      'redirect_uri is missing, not registered for this client, or not allowed on this server.',
    );
  }

  const state = params.get('state');
  const fail = (error: string, description: string) =>
    new AuthorizationError(error, description, redirectUri, state);

  if (params.get('response_type') !== 'code') {
    throw fail('unsupported_response_type', 'Only response_type=code is supported.');
  }

  const codeChallenge = params.get('code_challenge');

  if (params.get('code_challenge_method') !== 'S256' || !isValidCodeChallenge(codeChallenge)) {
    throw fail('invalid_request', 'PKCE with code_challenge_method=S256 is required.');
  }

  // RFC 8707: tokens are only issued for this server's MCP endpoint.
  const resource = params.get('resource');

  if (resource && !isSameResource(resource, resourceUrl)) {
    throw fail('invalid_target', `resource must be ${resourceUrl}.`);
  }

  return {
    client,
    redirectUri,
    state,
    codeChallenge,
    scope: resolveScope(params.get('scope')),
    resource: normalizeResource(resourceUrl) as string,
  };
}

interface ConsentTicket {
  type: typeof CONSENT_TICKET_TYPE;
  userId: string;
  clientId: string;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  scope: string;
  resource: string;
}

/**
 * Tickets use their own key derived from the app secret. Sealed with secret() itself, a
 * ticket would decrypt as a login token and checkAuth would accept it as a session.
 */
function consentTicketKey() {
  return hash(secret(), CONSENT_TICKET_TYPE);
}

/**
 * The consent screen gets a short-lived encrypted ticket binding the signed-in user to the
 * validated request. Approving requires the ticket and the same user's session token, so a
 * cross-site request can neither forge nor alter a consent.
 */
export function createConsentTicket(userId: string, request: AuthorizationRequest) {
  const ticket: ConsentTicket = {
    type: CONSENT_TICKET_TYPE,
    userId,
    clientId: request.client.clientId,
    redirectUri: request.redirectUri,
    state: request.state,
    codeChallenge: request.codeChallenge,
    scope: request.scope,
    resource: request.resource,
  };

  return createSecureToken(ticket, consentTicketKey(), { expiresIn: CONSENT_TICKET_TTL_SECONDS });
}

export function readConsentTicket(ticket: unknown, userId: string): ConsentTicket {
  const payload =
    typeof ticket === 'string'
      ? (parseSecureToken(ticket, consentTicketKey()) as ConsentTicket | null)
      : null;

  if (!payload || payload.type !== CONSENT_TICKET_TYPE || payload.userId !== userId) {
    throw new McpOAuthError(
      'invalid_request',
      'The authorization request expired or is invalid. Start again from the app.',
    );
  }

  return payload;
}

/** Records the user's decision and returns where to send the browser. */
export async function completeConsent(options: {
  ticket: ConsentTicket;
  approved: boolean;
  issuer: string;
  fetchImpl?: typeof fetch;
}) {
  const { ticket, approved, issuer, fetchImpl = fetch } = options;

  // RFC 9207: identify the issuer in every authorization response.
  if (!approved) {
    return buildRedirect(ticket.redirectUri, {
      error: 'access_denied',
      error_description: 'The user denied the request.',
      state: ticket.state,
      iss: issuer,
    });
  }

  const client = await getClient(ticket.clientId, fetchImpl);

  // The client or the allowlist may have changed since the consent screen was shown.
  if (resolveRedirectUri(client, ticket.redirectUri) !== ticket.redirectUri) {
    throw new McpOAuthError('invalid_request', 'redirect_uri is no longer allowed.');
  }

  const grant = await upsertGrant({
    id: uuid(),
    userId: ticket.userId,
    clientId: client.id,
    scope: ticket.scope,
    resource: ticket.resource,
  });

  const code = generateAuthorizationCode();

  await createCode({
    id: uuid(),
    codeHash: hashCredential(code),
    grantId: grant.id,
    redirectUri: ticket.redirectUri,
    codeChallenge: ticket.codeChallenge,
    scope: ticket.scope,
    resource: ticket.resource,
    expiresAt: new Date(Date.now() + AUTHORIZATION_CODE_TTL_SECONDS * 1000),
  });

  return buildRedirect(ticket.redirectUri, { code, state: ticket.state, iss: issuer });
}
