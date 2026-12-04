import { useMutation } from '@tanstack/react-query';
import { oauthRequest } from '@/app/oauth/oauth-client';
import { ConfirmationForm } from '@/components/common/ConfirmationForm';
import { useMessages, useModified } from '@/components/hooks';
import { Trash } from '@/components/icons';
import { DialogButton } from '@/components/input/DialogButton';

export function AuthorizedAppRevokeButton({ grantId, name }: { grantId: string; name: string }) {
  const { t, labels, messages } = useMessages();
  const { touch } = useModified();
  const { mutateAsync, isPending, error } = useMutation({
    mutationFn: async () => {
      const { ok, data } = await oauthRequest(`/oauth/grants/${grantId}`, { method: 'DELETE' });

      if (!ok) {
        throw new Error(data?.error_description ?? 'Request failed');
      }
    },
  });

  const handleConfirm = async (close: () => void) => {
    await mutateAsync(undefined, {
      onSuccess: () => {
        touch('authorized-apps');
        close();
      },
    });
  };

  return (
    <DialogButton icon={<Trash />} title={t(labels.confirm)} variant="quiet" width="400px">
      {({ close }) => (
        <ConfirmationForm
          message={t.rich(messages.confirmRemove, {
            target: name,
            b: chunks => <b>{chunks}</b>,
          })}
          isLoading={isPending}
          error={error?.message}
          onConfirm={handleConfirm.bind(null, close)}
          onClose={close}
          buttonLabel={t(labels.revoke)}
          buttonVariant="danger"
        />
      )}
    </DialogButton>
  );
}
