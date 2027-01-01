import { Anchor, Button, Drawer, Fieldset, Group, ScrollArea, Stack, Table, Text } from '@mantine/core';
import type { FormEvent, ReactNode, RefObject } from 'react';
import { Link } from 'react-router';
import { t } from '../i18n';
import { names } from './catalogText';

// What the pages for policies and for users share.

export function Rows({ label, columns, actions, children }: { label: string; columns: string[]; actions: boolean; children: ReactNode }) {
  return (
    <ScrollArea>
      <Table className="data-table compact" verticalSpacing="xs" aria-label={label}>
        <Table.Thead><Table.Tr>{columns.map((column) => <Table.Th key={column}>{column}</Table.Th>)}{actions && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
        <Table.Tbody>{children}</Table.Tbody>
      </Table>
    </ScrollArea>
  );
}

export function Name({ name, description }: { name: string; description?: string }) {
  return <Table.Td data-label={t('common.name')}><Text size="sm" fw={600}>{name}</Text>{description && <Text size="sm" c="dimmed">{description}</Text>}</Table.Td>;
}

export function Names({ of, none, to }: { of: string[]; none: string; to?: string }) {
  if (of.length > 0 && to) return <Anchor component={Link} to={to} size="sm">{names(of)}</Anchor>;
  return of.length > 0 ? <Text size="sm">{names(of)}</Text> : <Text size="sm" c="dimmed">{none}</Text>;
}

export function EditorDrawer({ title, submitLabel, form, alert, busy, onClose, submit, children }: { title: string; submitLabel: string; form: RefObject<HTMLFormElement | null>; alert: ReactNode; busy: boolean; onClose(): void; submit(event: FormEvent): void; children: ReactNode }) {
  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={title} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={form} onSubmit={submit} noValidate>
        <Stack>
          {alert}
          <Fieldset variant="unstyled" disabled={busy}><Stack>{children}</Stack></Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{submitLabel}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}
