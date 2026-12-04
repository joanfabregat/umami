import { z } from 'zod';
import { uuid } from '@/lib/crypto';
import {
  CLIENT_METADATA_TTL_SECONDS,
  getClientMetadataHosts,
  MCP_OAUTH_SCOPE,
  TOKEN_ENDPOINT_AUTH_METHODS,
  type TokenEndpointAuthMethod,
  UNUSED_CLIENT_TTL_SECONDS,
} from './config';
import { McpOAuthError } from './errors';
import { isRedirectUriAllowed, matchesRedirectUri } from './redirect';
import {
  createClient,
  deleteUnusedClients,
  findClientByClientId,
  upsertClientByClientId,
} from './store';
import { generateClientId, generateClientSecret, hashCredential, safeEqual } from './tokens';

export interface OAuthClient {
  id: string;
  clientId: string;
  clientName: string;
  clientUri: string | null;
  redirectUris: string[];
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  clientSecretHash: string | null;
}

const MAX_METADATA_BYTES = 64 * 1024;
const METADATA_FETCH_TIMEOUT_MS = 5000;

const httpsUrl = z
  .string()
  .max(2048)
  .refine(value => {
    try {
      return new URL(value).protocol === 'https:';
    } catch {
      return false;
    }
  }, 'Must be an https URL.');

/** RFC 7591 client metadata. Unknown fields are ignored. */
const registrationSchema = z.object({
  redirect_uris: z.array(z.string().max(2048)).min(1).max(10),
  token_endpoint_auth_method: z.enum(TOKEN_ENDPOINT_AUTH_METHODS).default('client_secret_basic'),
  grant_types: z
    .array(z.enum(['authorization_code', 'refresh_token']))
    .min(1)
    .default(['authorization_code']),
  response_types: z.array(z.literal('code')).min(1).default(['code']),
  client_name: z.string().trim().min(1).max(255).optional(),
  client_uri: httpsUrl.optional(),
  scope: z.string().max(255).optional(),
  application_type: z.enum(['web', 'native']).optional(),
  software_id: z.string().max(255).optional(),
  software_version: z.string().max(255).optional(),
});

function toClient(row: {
  id: string;
  clientId: string;
  clientName: string;
  clientUri: string | null;
  redirectUris: unknown;
  tokenEndpointAuthMethod: string;
  clientSecretHash: string | null;
}): OAuthClient {
  return {
    id: row.id,
    clientId: row.clientId,
    clientName: row.clientName,
    clientUri: row.clientUri,
    redirectUris: Array.isArray(row.redirectUris) ? (row.redirectUris as string[]) : [],
    tokenEndpointAuthMethod: row.tokenEndpointAuthMethod as TokenEndpointAuthMethod,
    clientSecretHash: row.clientSecretHash,
  };
}

function assertRedirectUris(uris: string[]) {
  const rejected = uris.filter(uri => !isRedirectUriAllowed(uri));

  if (rejected.length) {
    throw new McpOAuthError(
      'invalid_redirect_uri',
      `Redirect URI not allowed on this server: ${rejected.join(', ')}. ` +
        'The administrator can allow it with MCP_OAUTH_REDIRECT_URIS.',
    );
  }
}

/** Dynamic client registration (RFC 7591). */
export async function registerClient(body: unknown) {
  const result = registrationSchema.safeParse(body ?? {});

  if (!result.success) {
    throw new McpOAuthError(
      'invalid_client_metadata',
      result.error.issues
        .map(issue => `${issue.path.join('.') || 'body'}: ${issue.message}`)
        .join('; '),
    );
  }

  const metadata = result.data;

  assertRedirectUris(metadata.redirect_uris);

  if (!metadata.grant_types.includes('authorization_code')) {
    throw new McpOAuthError(
      'invalid_client_metadata',
      'grant_types must include authorization_code.',
    );
  }

  // Housekeeping: registration is unauthenticated, so abandoned registrations are pruned here.
  await deleteUnusedClients(new Date(Date.now() - UNUSED_CLIENT_TTL_SECONDS * 1000));

  const clientId = generateClientId();
  const clientSecret =
    metadata.token_endpoint_auth_method === 'none' ? undefined : generateClientSecret();
  const clientName = metadata.client_name ?? 'MCP client';
  const registered = {
    redirect_uris: metadata.redirect_uris,
    token_endpoint_auth_method: metadata.token_endpoint_auth_method,
    grant_types: metadata.grant_types,
    response_types: metadata.response_types,
    client_name: clientName,
    ...(metadata.client_uri ? { client_uri: metadata.client_uri } : {}),
    ...(metadata.application_type ? { application_type: metadata.application_type } : {}),
    ...(metadata.software_id ? { software_id: metadata.software_id } : {}),
    ...(metadata.software_version ? { software_version: metadata.software_version } : {}),
    scope: MCP_OAUTH_SCOPE,
  };

  const row = await createClient({
    id: uuid(),
    clientId,
    clientSecretHash: clientSecret ? hashCredential(clientSecret) : null,
    clientName,
    clientUri: metadata.client_uri ?? null,
    redirectUris: metadata.redirect_uris,
    tokenEndpointAuthMethod: metadata.token_endpoint_auth_method,
    metadata: registered,
  });

  return {
    client_id: clientId,
    client_id_issued_at: Math.floor(row.createdAt.getTime() / 1000),
    ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
    ...registered,
  };
}

/** A client ID that is an https URL refers to a client ID metadata document. */
export function isClientMetadataUrl(clientId: string) {
  return clientId.startsWith('https://');
}

function assertClientMetadataUrl(clientId: string) {
  let url: URL;

  try {
    url = new URL(clientId);
  } catch {
    throw new McpOAuthError('invalid_client', 'Malformed client_id URL.');
  }

  const valid =
    url.protocol === 'https:' &&
    !url.username &&
    !url.password &&
    !url.hash &&
    url.pathname !== '/' &&
    !/\/\.{1,2}(\/|$)/.test(url.pathname) &&
    url.href === clientId;

  if (!valid) {
    throw new McpOAuthError('invalid_client', 'Malformed client_id URL.');
  }

  // Fetching arbitrary URLs from the server is an SSRF risk; only operator-approved hosts.
  if (!getClientMetadataHosts().includes(url.hostname.toLowerCase())) {
    throw new McpOAuthError(
      'invalid_client',
      `Client ID metadata documents from ${url.hostname} are not allowed on this server. ` +
        'The administrator can allow the host with MCP_OAUTH_CLIENT_METADATA_HOSTS.',
    );
  }
}

const clientMetadataDocumentSchema = z.object({
  client_id: z.string(),
  client_name: z.string().trim().min(1).max(255),
  client_uri: httpsUrl.optional(),
  redirect_uris: z.array(z.string().max(2048)).min(1).max(20),
  token_endpoint_auth_method: z.string().default('none'),
});

/** Reads a response body, giving up as soon as it passes `limit` bytes. */
async function readCapped(response: Response, limit: number) {
  const tooLarge = () =>
    new McpOAuthError('invalid_client', 'Client ID metadata document is too large.');

  if (Number(response.headers.get('content-length')) > limit) {
    throw tooLarge();
  }

  if (!response.body) {
    return '';
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;

  for (;;) {
    const { done, value } = await reader.read();

    if (done) {
      break;
    }

    size += value.byteLength;

    if (size > limit) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }

    chunks.push(value);
  }

  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** Failed metadata lookups, so an unknown client_id cannot trigger a fetch per request. */
const failedMetadataLookups = new Map<string, { error: McpOAuthError; until: number }>();
const FAILED_LOOKUP_TTL_MS = 60_000;
const FAILED_LOOKUP_MAX = 1000;

/** For tests. */
export function clearClientMetadataFailures() {
  failedMetadataLookups.clear();
}

async function fetchClientMetadataDocument(clientId: string, fetchImpl: typeof fetch) {
  let response: Response;

  try {
    response = await fetchImpl(clientId, {
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(METADATA_FETCH_TIMEOUT_MS),
    });
  } catch {
    throw new McpOAuthError('invalid_client', 'Could not fetch the client ID metadata document.');
  }

  if (!response.ok) {
    throw new McpOAuthError(
      'invalid_client',
      `Client ID metadata document returned HTTP ${response.status}.`,
    );
  }

  const text = await readCapped(response, MAX_METADATA_BYTES);

  let json: unknown;

  try {
    json = JSON.parse(text);
  } catch {
    throw new McpOAuthError('invalid_client', 'Client ID metadata document is not valid JSON.');
  }

  const result = clientMetadataDocumentSchema.safeParse(json);

  if (!result.success) {
    throw new McpOAuthError('invalid_client', 'Client ID metadata document is invalid.');
  }

  const document = result.data;

  if (document.client_id !== clientId) {
    throw new McpOAuthError(
      'invalid_client',
      'client_id in the metadata document does not match its URL.',
    );
  }

  // Confidential CIMD clients would need private_key_jwt, which this server does not support.
  if (document.token_endpoint_auth_method !== 'none') {
    throw new McpOAuthError(
      'invalid_client',
      `Unsupported token_endpoint_auth_method: ${document.token_endpoint_auth_method}.`,
    );
  }

  return document;
}

/** Resolves a client ID metadata document client, refreshing the cached copy when stale. */
async function resolveMetadataDocumentClient(clientId: string, fetchImpl: typeof fetch) {
  assertClientMetadataUrl(clientId);

  const cached = await findClientByClientId(clientId);
  const fetchedAt = (cached?.updatedAt ?? cached?.createdAt)?.getTime() ?? 0;

  if (cached && Date.now() - fetchedAt < CLIENT_METADATA_TTL_SECONDS * 1000) {
    return toClient(cached);
  }

  const failed = failedMetadataLookups.get(clientId);

  if (failed && failed.until > Date.now()) {
    throw failed.error;
  }

  let document: Awaited<ReturnType<typeof fetchClientMetadataDocument>>;

  try {
    document = await fetchClientMetadataDocument(clientId, fetchImpl);
    failedMetadataLookups.delete(clientId);
  } catch (error) {
    if (error instanceof McpOAuthError) {
      if (failedMetadataLookups.size >= FAILED_LOOKUP_MAX) {
        failedMetadataLookups.clear();
      }
      failedMetadataLookups.set(clientId, { error, until: Date.now() + FAILED_LOOKUP_TTL_MS });
    }
    throw error;
  }

  const row = await upsertClientByClientId(clientId, {
    id: cached?.id ?? uuid(),
    clientName: document.client_name,
    clientUri: document.client_uri ?? null,
    redirectUris: document.redirect_uris,
    tokenEndpointAuthMethod: 'none',
    metadata: document,
  });

  return toClient(row);
}

export async function getClient(
  clientId: unknown,
  fetchImpl: typeof fetch = fetch,
): Promise<OAuthClient> {
  if (typeof clientId !== 'string' || !clientId || clientId.length > 500) {
    throw new McpOAuthError('invalid_client', 'Unknown client.', 401);
  }

  if (isClientMetadataUrl(clientId)) {
    return resolveMetadataDocumentClient(clientId, fetchImpl);
  }

  const row = await findClientByClientId(clientId);

  if (!row) {
    throw new McpOAuthError('invalid_client', 'Unknown client.', 401);
  }

  return toClient(row);
}

/**
 * The redirect URI must match one the client registered exactly (loopback port aside) and
 * also be on the operator's allowlist.
 */
export function resolveRedirectUri(client: OAuthClient, requested: unknown) {
  if (requested === undefined || requested === null || requested === '') {
    return null;
  }

  if (typeof requested !== 'string') {
    return null;
  }

  const registered = client.redirectUris.some(uri => matchesRedirectUri(uri, requested));

  return registered && isRedirectUriAllowed(requested) ? requested : null;
}

function readBasicCredentials(authorization: string | null) {
  if (!authorization?.toLowerCase().startsWith('basic ')) {
    return null;
  }

  try {
    const decoded = Buffer.from(authorization.slice(6).trim(), 'base64').toString('utf8');
    const index = decoded.indexOf(':');

    if (index < 0) {
      return null;
    }

    return {
      clientId: decodeURIComponent(decoded.slice(0, index)),
      clientSecret: decodeURIComponent(decoded.slice(index + 1)),
    };
  } catch {
    return null;
  }
}

/** Authenticates the client at the token and revocation endpoints. */
export async function authenticateClient(
  form: URLSearchParams,
  authorization: string | null,
  fetchImpl: typeof fetch = fetch,
) {
  const basic = readBasicCredentials(authorization);
  const formClientId = form.get('client_id');

  if (basic && formClientId && basic.clientId !== formClientId) {
    throw new McpOAuthError('invalid_client', 'Conflicting client credentials.', 401);
  }

  const clientId = basic?.clientId ?? formClientId;
  const client = await getClient(clientId, fetchImpl);

  if (client.tokenEndpointAuthMethod === 'none') {
    return client;
  }

  // Accept the secret by either method: clients do not always use the one they registered.
  const secret = basic?.clientSecret ?? form.get('client_secret');

  if (
    !secret ||
    !client.clientSecretHash ||
    !safeEqual(hashCredential(secret), client.clientSecretHash)
  ) {
    throw new McpOAuthError('invalid_client', 'Client authentication failed.', 401);
  }

  return client;
}
