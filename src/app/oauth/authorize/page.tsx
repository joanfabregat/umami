import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { AuthorizePage } from './AuthorizePage';

export const dynamic = 'force-dynamic';

/** OAuth authorization endpoint for MCP clients: sign in, then a consent screen. */
export default async function () {
  if (process.env.MCP_ENABLED !== '1' || process.env.MCP_OAUTH_ENABLED !== '1') {
    notFound();
  }

  return <AuthorizePage />;
}

export const metadata: Metadata = {
  title: 'Authorize',
  referrer: 'no-referrer',
};
