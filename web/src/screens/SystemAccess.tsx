import { Badge, Button, Group, Modal, Stack, Text } from '@mantine/core';
import { t } from '../i18n';

// SystemAccessBadge marks an add-on that runs with system access (privileged). Only its details page gives the reason.
export function SystemAccessBadge() {
  return <Badge color="violet" variant="light">{t('addons.privileged')}</Badge>;
}

interface ConfirmSystemAccessModalProps {
  opened: boolean;
  name: string;
  // update is a reviewed update that newly runs with system access, rather than an install.
  update: boolean;
  onClose(): void;
  onConfirm(): void;
}

export function ConfirmSystemAccessModal({ opened, name, update, onClose, onConfirm }: ConfirmSystemAccessModalProps) {
  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={update ? t('addons.systemAccess.updateTitle', { name }) : t('addons.systemAccess.installTitle', { name })}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close') }}
    >
      <Stack>
        <Group>
          <SystemAccessBadge />
        </Group>
        <Text size="sm">
          {update ? t('addons.systemAccess.updateText', { name }) : t('addons.systemAccess.installText', { name })}
        </Text>
        <Group justify="flex-end" gap="xs">
          <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
          <Button onClick={onConfirm}>{update ? t('addons.systemAccess.installUpdate') : t('addons.systemAccess.install')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
