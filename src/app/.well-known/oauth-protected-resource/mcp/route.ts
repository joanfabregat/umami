import { oauthPreflight } from '@/lib/mcp/oauth/errors';
import { metadataResponse, oauthEndpoint } from '@/lib/mcp/oauth/http';
import { getProtectedResourceMetadata } from '@/lib/mcp/oauth/metadata';

export const dynamic = 'force-dynamic';

/** RFC 9728 protected resource metadata for /mcp (path-specific location). */
export const GET = oauthEndpoint(async request =>
  metadataResponse(getProtectedResourceMetadata(request.headers)),
);

export const OPTIONS = oauthPreflight;
