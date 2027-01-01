import { Button, Group, List, Modal, Stack, Text } from '@mantine/core';
import { useState } from 'react';
import { versionLabel } from '../addons';
import { t } from '../i18n';
import type { AddonDetailResponse } from '../types';
import { JournalAccessNote, PfbAccessNote, SystemAccessNote } from './SystemAccess';

interface InstallAddonModalProps {
  // addon is the add-on to install, with its manifest; null closes the dialog.
  addon: AddonDetailResponse | null;
  loading: boolean;
  onClose(): void;
  onConfirm(): void;
}

// InstallAddonModal says what installing an add-on does and what the add-on asks for, before anything happens.
export function InstallAddonModal({ addon, loading, onClose, onConfirm }: InstallAddonModalProps) {
  // What the dialog is about stays while it fades out, after the caller has cleared it.
  const [shown, setShown] = useState(addon);
  if (addon && addon !== shown) setShown(addon);
  const manifest = shown?.manifest;
  const name = shown?.name ?? '';
  const version = shown ? versionLabel(shown.name, shown.application, shown.version) : '';
  const publish = manifest?.bus?.publish ?? [];
  const subscribe = manifest?.bus?.subscribe ?? [];
  const interfaces = manifest?.interfaces ?? [];
  const ports = manifest?.ports;
  return (
    <Modal
      opened={addon !== null}
      onClose={() => { if (!loading) onClose(); }}
      title={t('addons.install.title', { name })}
      centered
      lockScroll={false}
      closeOnEscape={!loading}
      closeOnClickOutside={!loading}
      closeButtonProps={{ 'aria-label': t('common.close'), disabled: loading }}
    >
      <Stack>
        <Text size="sm">
          {shown?.staged?.present ? t('addons.install.body', { name, version }) : t('addons.install.body.download', { name, version })}
        </Text>
        {shown?.settingsKept && <Text size="sm">{t('addons.install.settingsKept')}</Text>}
        {manifest?.systemAccess && <SystemAccessNote reasons={manifest.systemAccess.reasons} />}
        {manifest?.journalAccess && <JournalAccessNote reasons={manifest.journalAccess.reasons} />}
        {manifest?.pfblockerngAccess && <PfbAccessNote reasons={manifest.pfblockerngAccess.reasons} />}
        {publish.length + subscribe.length > 0 && (
          <Stack gap={4}>
            <Text size="sm" fw={600}>{t('addons.install.events')}</Text>
            <List size="sm" spacing={2}>
              {publish.map((spec) => <List.Item key={`pub:${spec.topic}`}>{t('addons.install.events.publish', { title: spec.title || spec.topic })}</List.Item>)}
              {subscribe.map((spec) => <List.Item key={`sub:${spec.topic}`}>{t('addons.install.events.subscribe', { title: spec.title || spec.topic })}</List.Item>)}
            </List>
            <Text size="xs" c="dimmed">{t('addons.install.events.hint')}</Text>
          </Stack>
        )}
        {interfaces.length > 0 && (
          <Stack gap={4}>
            <Text size="sm" fw={600}>{t('addons.install.interfaces')}</Text>
            <List size="sm" spacing={2}>
              {interfaces.map((spec) => <List.Item key={spec.name}>{spec.title || spec.name}</List.Item>)}
            </List>
          </Stack>
        )}
        {ports && ((ports.fixed?.length ?? 0) > 0 || ports.userDefined) && (
          <Stack gap={4}>
            <Text size="sm" fw={600}>{t('addons.install.ports')}</Text>
            {(ports.fixed?.length ?? 0) > 0 && (
              <List size="sm" spacing={2}>
                {(ports.fixed ?? []).map((port) => {
                  const args = { name: port.name, protocol: (port.protocol ?? '').toUpperCase(), port: port.port };
                  return (
                    <List.Item key={port.name} className="tabular">
                      {port.lastPort ? t('addons.install.port.range', { ...args, lastPort: port.lastPort }) : t('addons.install.port', args)}
                    </List.Item>
                  );
                })}
              </List>
            )}
            {ports.userDefined && <Text size="xs" c="dimmed">{t('addons.install.ports.more')}</Text>}
          </Stack>
        )}
        <Group justify="flex-end" gap="xs">
          <Button variant="default" disabled={loading} onClick={onClose}>{t('common.cancel')}</Button>
          <Button loading={loading} onClick={onConfirm}>{t('addons.install')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
