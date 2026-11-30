import { Button, Group, Modal, Radio, Stack, Text } from '@mantine/core';
import { useState } from 'react';
import type { AddonSettingsChoice } from '../types';

interface UninstallAddonModalProps {
  opened: boolean;
  name: string;
  loading: boolean;
  onClose(): void;
  onConfirm(settings: AddonSettingsChoice): void;
}

export function UninstallAddonModal({ opened, name, loading, onClose, onConfirm }: UninstallAddonModalProps) {
  // No default: the administrator chooses each time whether the settings stay.
  const [settings, setSettings] = useState<AddonSettingsChoice | ''>('');
  const [wasOpened, setWasOpened] = useState(opened);
  if (wasOpened !== opened) {
    setWasOpened(opened);
    setSettings('');
  }
  return (
    <Modal
      opened={opened}
      onClose={() => { if (!loading) onClose(); }}
      title={name ? `Uninstall ${name}` : 'Uninstall add-on'}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': 'Close' }}
    >
      <Stack>
        <Text size="sm" c="dimmed">
          The running add-on stops and is removed when you apply the change in <strong>Review and apply</strong>.
        </Text>
        <Radio.Group label="Settings" value={settings} onChange={(value) => setSettings(value as AddonSettingsChoice)}>
          <Stack gap="xs" mt="xs">
            <Radio value="keep" disabled={loading} label="Keep settings" description="Installing it again starts from them, secrets included." />
            <Radio value="delete" disabled={loading} label="Delete settings" description="Its settings and secrets are deleted." />
          </Stack>
        </Radio.Group>
        <Group justify="flex-end" gap="xs">
          <Button variant="default" disabled={loading} onClick={onClose}>Cancel</Button>
          <Button color="red" loading={loading} disabled={settings === ''} onClick={() => { if (settings) onConfirm(settings); }}>Uninstall</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
