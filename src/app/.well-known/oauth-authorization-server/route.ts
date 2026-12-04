import { oauthPreflight } from '@/lib/mcp/oauth/errors';
import { metadataResponse, oauthEndpoint } from '@/lib/mcp/oauth/http';
import { getAuthorizationServerMetadata } from '@/lib/mcp/oauth/metadata';

export const dynamic = 'force-dynamic';

/** RFC 8414 authorization server metadata for the MCP OAuth server. */
export const GET = oauthEndpoint(async request =>
  metadataResponse(getAuthorizationServerMetadata(request.headers)),
);

export const OPTIONS = oauthPreflight;
