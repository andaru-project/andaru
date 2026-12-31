import { Button, Checkbox, Group, Modal, ScrollArea, Stack, Textarea, TextInput } from '@mantine/core';
import { useState, type FormEvent } from 'react';
import { saveFailure } from '../api';
import { t } from '../i18n';
import type { Role } from '../types';
import { SaveAlert } from './SaveAlert';

interface RoleDialogProps {
  role?: Role;
  capabilities: string[];
  onClose(): void;
  onSessionLost(): void;
  onSave(role: Omit<Role, 'id' | 'builtIn'>): Promise<void>;
}

export function RoleDialog({ role, capabilities, onClose, onSessionLost, onSave }: RoleDialogProps) {
  const [name, setName] = useState(role?.name ?? '');
  const [description, setDescription] = useState(role?.description ?? '');
  const [selected, setSelected] = useState(role?.capabilities ?? []);
  const [nameError, setNameError] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!name.trim()) {
      setNameError(t('roles.dialog.nameRequired'));
      setError('');
      return;
    }
    setBusy(true);
    setNameError('');
    setError('');
    try {
      await onSave({ name: name.trim(), description, capabilities: [...selected].sort() });
      onClose();
    } catch (requestError) {
      if (requestError instanceof Error && 'status' in requestError && requestError.status === 401) onSessionLost();
      else setError(saveFailure(requestError, new Map(), t('roles.what.role')));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal opened onClose={() => { if (!busy) onClose(); }} closeOnClickOutside={!busy} closeOnEscape={!busy} title={role ? t('roles.editLabel', { name: role.name }) : t('roles.create')} centered size="lg" closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form onSubmit={submit}>
        <Stack>
          {error && <SaveAlert title={t('roles.dialog.failed')}>{error}</SaveAlert>}
          <TextInput data-autofocus error={nameError || undefined} label={t('roles.dialog.name')} maxLength={128} required value={name} onChange={(event) => { setName(event.currentTarget.value); setNameError(''); }} />
          <Textarea autosize label={t('roles.dialog.description')} maxLength={4096} maxRows={4} minRows={2} value={description} onChange={(event) => setDescription(event.currentTarget.value)} />
          <Checkbox.Group description={t('roles.dialog.capabilitiesHelp')} label={t('roles.dialog.capabilities')} value={selected} onChange={setSelected}>
            <ScrollArea.Autosize mah={260} mt="xs">
              <Stack gap="xs">{capabilities.map((capability) => <Checkbox key={capability} label={capability} value={capability} />)}</Stack>
            </ScrollArea.Autosize>
          </Checkbox.Group>
          <Group justify="flex-end"><Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button><Button loading={busy} type="submit">{t('roles.dialog.save')}</Button></Group>
        </Stack>
      </form>
    </Modal>
  );
}
