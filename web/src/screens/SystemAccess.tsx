import { Alert, Badge, Button, Group, List, Modal, Stack, Text } from '@mantine/core';
import { t } from '../i18n';
import { ShieldMark } from './Marks';

// SystemAccessBadge marks an add-on that runs with system access (privileged). Only its details page gives the reason.
export function SystemAccessBadge() {
  return <Badge color="violet" variant="light">{t('addons.privileged')}</Badge>;
}

// SystemAccessNote is why an add-on runs with system access, as its manifest says.
export function SystemAccessNote({ reasons }: { reasons?: string[] }) {
  const shown = (reasons ?? []).filter(Boolean);
  return (
    <Alert color="blue" variant="light" role="note" icon={<ShieldMark />} title={t('addons.detail.privileged')}>
      {shown.length > 0 && (
        <List size="sm" spacing={2}>
          {/* Reasons are distinct as declared, not necessarily once translated: keyed by position. */}
          {shown.map((reason, i) => <List.Item key={i}>{reason}</List.Item>)}
        </List>
      )}
    </Alert>
  );
}

interface ConfirmSystemAccessModalProps {
  opened: boolean;
  name: string;
  // reasons are why the new version needs system access, as its manifest says.
  reasons?: string[];
  onClose(): void;
  onConfirm(): void;
}

// ConfirmSystemAccessModal confirms a reviewed update that newly runs with system access.
export function ConfirmSystemAccessModal({ opened, name, reasons, onClose, onConfirm }: ConfirmSystemAccessModalProps) {
  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={t('addons.systemAccess.updateTitle', { name })}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close') }}
    >
      <Stack>
        <Group>
          <SystemAccessBadge />
        </Group>
        <Text size="sm">{t('addons.systemAccess.updateText', { name })}</Text>
        <SystemAccessNote reasons={reasons} />
        <Group justify="flex-end" gap="xs">
          <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
          <Button onClick={onConfirm}>{t('addons.systemAccess.installUpdate')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
