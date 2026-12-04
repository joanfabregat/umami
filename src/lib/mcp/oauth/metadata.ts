import {
  buildOAuthProtectedResourceMetadata,
  type OAuthMetadata,
  type OAuthProtectedResourceMetadata,
} from '@umami/mcp';
import {
  getClientMetadataHosts,
  getIssuer,
  getMcpResourceUrl,
  getOAuthEndpoints,
  isDynamicRegistrationEnabled,
  MCP_OAUTH_SCOPE,
  TOKEN_ENDPOINT_AUTH_METHODS,
} from './config';

type HeaderStore = Pick<Headers, 'get'>;

/** Authorization server metadata (RFC 8414). */
export function getAuthorizationServerMetadata(headers?: HeaderStore) {
  const endpoints = getOAuthEndpoints(headers);

  const metadata: OAuthMetadata & Record<string, unknown> = {
    issuer: getIssuer(headers),
    authorization_endpoint: endpoints.authorization,
    token_endpoint: endpoints.token,
    revocation_endpoint: endpoints.revocation,
    ...(isDynamicRegistrationEnabled() ? { registration_endpoint: endpoints.registration } : {}),
    scopes_supported: [MCP_OAUTH_SCOPE],
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: [...TOKEN_ENDPOINT_AUTH_METHODS],
    revocation_endpoint_auth_methods_supported: [...TOKEN_ENDPOINT_AUTH_METHODS],
    code_challenge_methods_supported: ['S256'],
    // RFC 9207: every authorization response carries `iss`.
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: getClientMetadataHosts().length > 0,
  };

  return metadata;
}

/** Protected resource metadata (RFC 9728) for the MCP endpoint. */
export function getProtectedResourceMetadata(headers?: HeaderStore) {
  const issuer = getIssuer(headers);
  const resource = new URL(getMcpResourceUrl(headers));
  const metadata: OAuthProtectedResourceMetadata = buildOAuthProtectedResourceMetadata({
    oauthMetadata: { issuer } as OAuthMetadata,
    resourceServerUrl: resource,
    scopesSupported: [MCP_OAUTH_SCOPE],
    resourceName: 'Umami',
  });

  // buildOAuthProtectedResourceMetadata uses URL#href, which adds a slash to a bare origin.
  return {
    ...metadata,
    resource: resource.href,
    bearer_methods_supported: ['header'],
  };
}
