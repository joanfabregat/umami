'use client';
import {
  Alert,
  AlertTitle,
  Button,
  Column,
  Heading,
  Icon,
  Loading,
  Row,
  Text,
} from '@umami/react-zen';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { useMessages } from '@/components/hooks';
import { Logo } from '@/components/svg';
import { setReturnUrl } from '@/lib/return-url';
import { oauthRequest } from '../oauth-client';

interface ConsentData {
  client: { name: string; uri: string | null; clientId: string };
  redirectHost: string;
  loopbackRedirect: boolean;
  user: { username: string };
  ticket: string;
}

type State =
  | { status: 'loading' }
  | { status: 'error'; message: string }
  | { status: 'consent'; data: ConsentData }
  | { status: 'redirecting' };

export function AuthorizePage() {
  const { t, labels, messages } = useMessages();
  const router = useRouter();
  const [state, setState] = useState<State>({ status: 'loading' });
  const [isPending, setIsPending] = useState(false);

  useEffect(() => {
    // Never show the consent screen inside a frame (clickjacking).
    if (window.top !== window.self) {
      setState({ status: 'error', message: t(messages.oauthRequestInvalid) });
      return;
    }

    const search = window.location.search;

    oauthRequest(`/oauth/consent${search}`).then(({ status, ok, data }) => {
      if (ok) {
        setState({ status: 'consent', data });
      } else if (status === 401 && data?.error === 'login_required') {
        setReturnUrl(`/oauth/authorize${search}`);
        router.replace('/login');
      } else if (data?.redirect) {
        setState({ status: 'redirecting' });
        window.location.replace(data.redirect);
      } else {
        setState({
          status: 'error',
          message: data?.error_description || t(messages.oauthRequestInvalid),
        });
      }
    });
  }, []);

  const decide = async (approved: boolean) => {
    if (state.status !== 'consent') {
      return;
    }

    setIsPending(true);

    const { ok, data } = await oauthRequest('/oauth/consent', {
      method: 'POST',
      body: JSON.stringify({ ticket: state.data.ticket, approved }),
    });

    if (ok && data?.redirect) {
      setState({ status: 'redirecting' });
      window.location.assign(data.redirect);
    } else {
      setIsPending(false);
      setState({
        status: 'error',
        message: data?.error_description || t(messages.oauthRequestInvalid),
      });
    }
  };

  return (
    <Column
      alignItems="center"
      justifyContent="flex-start"
      height="100vh"
      backgroundColor="surface-raised"
      style={{ paddingTop: '15vh' }}
    >
      {(state.status === 'loading' || state.status === 'redirecting') && (
        <Loading placement="absolute" />
      )}
      {(state.status === 'consent' || state.status === 'error') && (
        <Column alignItems="center" gap="6" style={{ maxWidth: 420, padding: '0 16px' }}>
          <Icon size="lg">
            <Logo />
          </Icon>
          <Heading>{t(labels.authorize)}</Heading>
          {state.status === 'error' && (
            <Alert variant="danger" data-test="oauth-error">
              <AlertTitle>{state.message}</AlertTitle>
            </Alert>
          )}
          {state.status === 'consent' && (
            <>
              <Column gap="3">
                <Text data-test="oauth-consent">
                  {t.rich(messages.oauthConsent, {
                    client: state.data.client.name,
                    username: state.data.user.username,
                  })}
                </Text>
                <Text color="muted">{t(messages.oauthConsentDetails)}</Text>
                <Text color="muted">
                  {t(messages.oauthRedirectNotice, { host: state.data.redirectHost })}
                </Text>
                {state.data.loopbackRedirect && (
                  <Alert>
                    <AlertTitle>
                      {t(messages.oauthLoopbackWarning, { host: state.data.redirectHost })}
                    </AlertTitle>
                  </Alert>
                )}
              </Column>
              <Row gap="3" width="100%">
                <Button
                  style={{ flex: 1 }}
                  isDisabled={isPending}
                  onPress={() => decide(false)}
                  data-test="button-deny"
                >
                  {t(labels.deny)}
                </Button>
                <Button
                  style={{ flex: 1 }}
                  variant="primary"
                  isDisabled={isPending}
                  onPress={() => decide(true)}
                  data-test="button-authorize"
                >
                  {t(labels.authorize)}
                </Button>
              </Row>
            </>
          )}
        </Column>
      )}
    </Column>
  );
}
