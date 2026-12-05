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

// JournalAccessNote says an add-on reads every log on the box, and why, as its manifest says.
export function JournalAccessNote({ reasons }: { reasons?: string[] }) {
  return <ReasonsNote title={t('addons.journalAccess')} reasons={reasons} />;
}

// shownReasons is a manifest's reasons that have text to show: the UI guards what the engine would never send.
function shownReasons(reasons: unknown): string[] {
  return Array.isArray(reasons) ? reasons.filter((r): r is string => typeof r === 'string' && r.trim() !== '') : [];
}

function ReasonsNote({ title, reasons }: { title: string; reasons?: string[] }) {
  const shown = shownReasons(reasons);
  return (
    <Alert color="blue" variant="light" role="note" icon={<ShieldMark />} title={title}>
      {shown.length > 0 && (
        <List size="sm" spacing={2}>
          {/* Reasons are distinct as declared, not necessarily once translated: keyed by position. */}
          {shown.map((reason, i) => <List.Item key={i}>{reason}</List.Item>)}
        </List>
      )}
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
  onClose(): void;
  onConfirm(): void;
}

// ConfirmGrantsModal confirms a reviewed update that newly runs with system access or newly reads the journal.
export function ConfirmGrantsModal({ opened, name, systemAccess, journalAccess, onClose, onConfirm }: ConfirmGrantsModalProps) {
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
            <Group>
              <SystemAccessBadge />
            </Group>
            <Text size="sm">{t('addons.systemAccess.updateText', { name })}</Text>
            {systemReasons.length > 0 && <SystemAccessNote reasons={systemReasons} />}
          </>
        )}
        {journalAccess && (
          <>
            <Text size="sm">{t('addons.journalAccess.updateText', { name })}</Text>
            {journalReasons.length > 0 && <JournalAccessNote reasons={journalReasons} />}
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
