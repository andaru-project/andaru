import type { ReactNode } from 'react';
import { Alert, Badge, Button, Group, List, Modal, Stack, Text } from '@mantine/core';
import { t } from '../i18n';
import { ShieldMark } from './Marks';

// SystemAccessBadge marks an add-on that runs with system access (privileged). Only its details page gives the reason.
export function SystemAccessBadge() {
  return <Badge color="violet" variant="light">{t('addons.privileged')}</Badge>;
}

// SystemAccessNote is why an add-on runs with system access, as its manifest says.
export function SystemAccessNote({ reasons }: { reasons?: string[] }) {
  return <ReasonsNote title={t('addons.detail.privileged')} reasons={reasons} />;
}

// JournalAccessNote says an add-on reads every log on the box, other add-ons' unscrubbed output too, and why, as its
// manifest says.
export function JournalAccessNote({ reasons }: { reasons?: string[] }) {
  return (
    <ReasonsNote title={t('addons.journalAccess')} reasons={reasons}>
      <Text size="sm">{t('addons.journalAccess.unscrubbed')}</Text>
    </ReasonsNote>
  );
}

// PfbAccessNote says an add-on asks pfBlockerNG about clients, and why, as its manifest says.
export function PfbAccessNote({ reasons }: { reasons?: string[] }) {
  return (
    <ReasonsNote title={t('addons.pfblockerngAccess')} reasons={reasons}>
      <Text size="sm">{t('addons.pfblockerngAccess.what')}</Text>
    </ReasonsNote>
  );
}

// shownReasons is a manifest's reasons that have text to show: the UI guards what the engine would never send.
function shownReasons(reasons: unknown): string[] {
  return Array.isArray(reasons) ? reasons.filter((r): r is string => typeof r === 'string' && r.trim() !== '') : [];
}

function ReasonsNote({ title, reasons, children }: { title: string; reasons?: string[]; children?: ReactNode }) {
  const shown = shownReasons(reasons);
  return (
    <Alert color="blue" variant="light" role="note" icon={<ShieldMark />} title={title}>
      <Stack gap="xs">
        {children}
        {shown.length > 0 && (
          <List size="sm" spacing={2}>
            {/* Reasons are distinct as declared, not necessarily once translated: keyed by position. */}
            {shown.map((reason, i) => <List.Item key={i}>{reason}</List.Item>)}
          </List>
        )}
      </Stack>
    </Alert>
  );
}

interface ConfirmGrantsModalProps {
  opened: boolean;
  name: string;
  // systemAccess is the update's reasons when it newly runs with system access.
  systemAccess?: string[];
  // journalAccess is the update's reasons when it newly reads the journal.
  journalAccess?: string[];
  // pfblockerngAccess is the update's reasons when it newly asks pfBlockerNG about clients.
  pfblockerngAccess?: string[];
  onClose(): void;
  onConfirm(): void;
}

// ConfirmGrantsModal confirms a reviewed update that newly runs with system access, reads the journal or asks pfBlockerNG.
export function ConfirmGrantsModal({ opened, name, systemAccess, journalAccess, pfblockerngAccess, onClose, onConfirm }: ConfirmGrantsModalProps) {
  // With no reasons, the sentence alone says it: a note would only repeat it.
  const journalReasons = shownReasons(journalAccess);
  const systemReasons = shownReasons(systemAccess);
  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={t('addons.grants.updateTitle', { name })}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': t('common.close') }}
    >
      <Stack>
        {systemAccess && (
          <>
            <Text size="sm">{t('addons.systemAccess.updateText', { name })}</Text>
            {systemReasons.length > 0 && <SystemAccessNote reasons={systemReasons} />}
          </>
        )}
        {journalAccess && (
          <>
            <Text size="sm">{t('addons.journalAccess.updateText', { name })}</Text>
            <Text size="sm">{t('addons.journalAccess.unscrubbed')}</Text>
            {journalReasons.length > 0 && <ReasonsNote title={t('addons.journalAccess')} reasons={journalReasons} />}
          </>
        )}
        {pfblockerngAccess && (
          <>
            <Text size="sm">{t('addons.pfblockerngAccess.updateText', { name })}</Text>
            <PfbAccessNote reasons={pfblockerngAccess} />
          </>
        )}
        <Group justify="flex-end" gap="xs">
          <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
          <Button onClick={onConfirm}>{t('addons.grants.installUpdate')}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
