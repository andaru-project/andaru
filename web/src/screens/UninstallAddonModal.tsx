import { Button, Group, Modal, Radio, Stack, Text } from '@mantine/core';
import { useState } from 'react';
import { t } from '../i18n';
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
      title={shown.settingsKept ? t('addons.uninstall.deleteSettings.title', { name: shown.name }) : t('addons.uninstall.title', { name: shown.name })}
      centered
      lockScroll={false}
      closeOnEscape={!loading}
      closeOnClickOutside={!loading}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: loading }}
    >
      <Stack>
        {shown.settingsKept ? (
          <Text size="sm">{t('addons.uninstall.deleteSettings.body')}</Text>
        ) : (
          <>
            <Text size="sm" c="dimmed">
              {t('addons.uninstall.body.before')}<strong>{t('nav.changes')}</strong>{t('addons.uninstall.body.after')}
            </Text>
            <Radio.Group label={t('addons.uninstall.settings')} value={settings} onChange={(value) => setSettings(value as AddonSettingsChoice)}>
              <Stack gap="xs" mt="xs">
                <Radio value="keep" disabled={loading} label={t('addons.uninstall.keep')} description={t('addons.uninstall.keep.description')} />
                <Radio value="delete" disabled={loading} label={t('addons.uninstall.delete')} description={t('addons.uninstall.delete.description')} />
              </Stack>
            </Radio.Group>
          </>
        )}
        <Group justify="flex-end" gap="xs">
          <Button variant="default" disabled={loading} onClick={onClose}>{t('common.cancel')}</Button>
          <Button color="red" loading={loading} disabled={choice === ''} onClick={() => { if (choice) onConfirm(choice); }}>
            {shown.settingsKept ? t('addons.uninstall.delete') : t('addons.uninstall')}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
