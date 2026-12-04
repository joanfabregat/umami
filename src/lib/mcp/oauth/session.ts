import { checkAuth } from '@/lib/auth';
import { McpOAuthError } from './errors';

/**
 * Consent and app management need a full browser session: not an API key, an OAuth token,
 * a share token, or a session still waiting for 2FA enrollment.
 */
export async function requireSessionUser(request: Request) {
  const auth = await checkAuth(request);

  if (!auth?.user?.id || auth.authType !== 'session') {
    throw new McpOAuthError('login_required', 'Sign in to Umami first.', 401);
  }

  if ('twoFactorSetupPending' in auth && auth.twoFactorSetupPending) {
    throw new McpOAuthError(
      'access_denied',
      'Finish setting up two-factor authentication first.',
      403,
    );
  }

  return auth.user as { id: string; username: string };
}
