import { Button, Group, Modal, Radio, Stack, Text } from '@mantine/core';
import { useState } from 'react';
import type { AddonSettingsChoice } from '../types';

interface UninstallAddonModalProps {
  opened: boolean;
  name: string;
  // settingsKept is an add-on already uninstalled: the only choice left is deleting its kept settings.
  settingsKept?: boolean;
  loading: boolean;
  onClose(): void;
  onConfirm(settings: AddonSettingsChoice): void;
}

export function UninstallAddonModal({ opened, name, settingsKept, loading, onClose, onConfirm }: UninstallAddonModalProps) {
  // No default: the administrator chooses each time whether the settings stay.
  const [settings, setSettings] = useState<AddonSettingsChoice | ''>('');
  const [wasOpened, setWasOpened] = useState(opened);
  if (wasOpened !== opened) {
    setWasOpened(opened);
    setSettings('');
  }
  // What the dialog is about stays while it fades out, after the caller has cleared it.
  const [shown, setShown] = useState({ name, settingsKept });
  if (opened && (shown.name !== name || shown.settingsKept !== settingsKept)) {
    setShown({ name, settingsKept });
  }
  const choice = shown.settingsKept ? 'delete' : settings;
  return (
    <Modal
      opened={opened}
      onClose={() => { if (!loading) onClose(); }}
      title={shown.settingsKept ? `Delete the settings of ${shown.name}` : `Uninstall ${shown.name}`}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': 'Close' }}
    >
      <Stack>
        {shown.settingsKept ? (
          <Text size="sm">The settings and secrets kept from the earlier install are deleted.</Text>
        ) : (
          <>
            <Text size="sm" c="dimmed">
              The running add-on stops and is removed when you apply the change in <strong>Review and apply</strong>.
            </Text>
            <Radio.Group label="Settings" value={settings} onChange={(value) => setSettings(value as AddonSettingsChoice)}>
              <Stack gap="xs" mt="xs">
                <Radio value="keep" disabled={loading} label="Keep settings" description="Installing it again starts from them, secrets included." />
                <Radio value="delete" disabled={loading} label="Delete settings" description="Its settings and secrets are deleted." />
              </Stack>
            </Radio.Group>
          </>
        )}
        <Group justify="flex-end" gap="xs">
          <Button variant="default" disabled={loading} onClick={onClose}>Cancel</Button>
          <Button color="red" loading={loading} disabled={choice === ''} onClick={() => { if (choice) onConfirm(choice); }}>
            {shown.settingsKept ? 'Delete settings' : 'Uninstall'}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
