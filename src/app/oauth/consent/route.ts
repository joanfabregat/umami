import {
  AuthorizationError,
  buildRedirect,
  completeConsent,
  createConsentTicket,
  readConsentTicket,
  validateAuthorizationRequest,
} from '@/lib/mcp/oauth/authorize';
import { getIssuer, getMcpResourceUrl } from '@/lib/mcp/oauth/config';
import { McpOAuthError, oauthJson } from '@/lib/mcp/oauth/errors';
import { oauthEndpoint } from '@/lib/mcp/oauth/http';
import { requireSessionUser } from '@/lib/mcp/oauth/session';

export const dynamic = 'force-dynamic';

/*
 * Backend of the consent screen at /oauth/authorize. Umami sessions are bearer tokens held by
 * the browser, so the page calls these endpoints with the user's token.
 */

/** Validates the authorization request and returns what the consent screen shows. */
export const GET = oauthEndpoint(async request => {
  const params = new URL(request.url).searchParams;
  const issuer = getIssuer(request.headers);

  let authorization: Awaited<ReturnType<typeof validateAuthorizationRequest>>;

  try {
    authorization = await validateAuthorizationRequest(params, getMcpResourceUrl(request.headers));
  } catch (error) {
    if (error instanceof AuthorizationError) {
      return oauthJson(
        {
          error: error.error,
          error_description: error.description,
          // Only errors for a trusted redirect URI are sent back to the client.
          ...(error.redirectUri
            ? {
                redirect: buildRedirect(error.redirectUri, {
                  error: error.error,
                  error_description: error.description,
                  state: error.state,
                  iss: issuer,
                }),
              }
            : {}),
        },
        400,
      );
    }

    throw error;
  }

  // Checked after validation, so a bad request is reported without asking the user to sign in.
  const user = await requireSessionUser(request);
  const redirect = new URL(authorization.redirectUri);

  return oauthJson({
    client: {
      name: authorization.client.clientName,
      uri: authorization.client.clientUri,
      clientId: authorization.client.clientId,
    },
    redirectHost: redirect.host,
    loopbackRedirect: ['localhost', '127.0.0.1', '[::1]'].includes(redirect.hostname),
    scope: authorization.scope,
    resource: authorization.resource,
    user: { username: user.username },
    ticket: createConsentTicket(user.id, authorization),
  });
});

/** Records approval or denial and returns the client redirect. */
export const POST = oauthEndpoint(async request => {
  const user = await requireSessionUser(request);
  let body: { ticket?: unknown; approved?: unknown };

  try {
    body = await request.json();
  } catch {
    throw new McpOAuthError('invalid_request', 'Request body must be JSON.');
  }

  const ticket = readConsentTicket(body?.ticket, user.id);
  const redirect = await completeConsent({
    ticket,
    approved: body?.approved === true,
    issuer: getIssuer(request.headers),
  });

  return oauthJson({ redirect });
});
