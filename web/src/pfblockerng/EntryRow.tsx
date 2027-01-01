import { Badge, Button, Group, Stack, Switch, Text } from '@mantine/core';
import type { ReactNode } from 'react';
import { t } from '../i18n';

// EntryRow is an entry of a list: its switch, and what can be done with it. words says that its name is no identifier. children
// are more fields of it.
export function EntryRow({ name, note, words, enabled, readOnly, error, children, onToggle, onEdit, onRemove }: { name: string; note?: string; words?: boolean; enabled: boolean; readOnly: boolean; error?: string; children?: ReactNode; onToggle(): void; onEdit?(): void; onRemove?(): void }) {
  return (
    <Stack gap={0}>
      {/* Where the switch and the name have no 16rem beside them, as on a phone, the buttons go below. Remove alone stays beside them. */}
      <Group gap="0.25rem var(--mantine-spacing-xs)">
        <Group gap="xs" wrap="nowrap" flex={onEdit || children ? '1 1 16rem' : 1} miw={0}>
          {readOnly ? <Text size="xs" c="dimmed">{t(enabled ? 'common.on' : 'common.off')}</Text> : <Switch styles={{ body: { alignItems: 'center' } }} checked={enabled} aria-label={t('pfb.list.entry.enable', { name })} aria-invalid={error ? true : undefined} onChange={onToggle} />}
          <Group gap="xs" miw={0}>
            <Text size="sm" ff={words ? undefined : 'monospace'} c={enabled ? undefined : 'dimmed'} style={{ overflowWrap: 'anywhere' }}>{name}</Text>
            {note && <Badge size="xs" variant="light" color="gray">{note}</Badge>}
          </Group>
        </Group>
        <Group gap={4} wrap="nowrap" ml="auto">
          {children}
          {onEdit && <Button size="compact-xs" variant="default" aria-label={t(readOnly ? 'pfb.scripts.view' : 'common.editNamed', { name })} onClick={onEdit}>{t(readOnly ? 'common.view' : 'common.edit')}</Button>}
          {!readOnly && onRemove && <Button size="compact-xs" variant="subtle" color="red" aria-label={t('pfb.list.entry.remove', { name })} onClick={onRemove}>{t('common.remove')}</Button>}
        </Group>
      </Group>
      {error && <Text size="xs" className="error-text" role="alert">{error}</Text>}
    </Stack>
  );
}
