import { Badge, Button, Code, Group, List, SimpleGrid, Table, Text } from '@mantine/core';
import { type ReactNode, useId, useState } from 'react';
import { fieldChanges, isSecret, type ObjectDifference, resolveReferences } from '../changes';
import { t } from '../i18n';
import { rangeText } from '../schedules';
import type { ScheduleRange } from '../types';

const wrap = { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } as const;
const empty = (value: unknown) => value === '' || (Array.isArray(value) && value.length === 0);

const isRange = (value: unknown): value is ScheduleRange => typeof value === 'object' && value !== null && 'weekdays' in value && Array.isArray(value.weekdays) && value.weekdays.every((day) => typeof day === 'number') && 'start' in value && 'end' in value;

// words is a value as a person reads it: undefined for an object, which only JSON shows whole.
function words(value: unknown): string | undefined {
  if (typeof value === 'boolean') return value ? t('common.on') : t('common.off');
  if (typeof value === 'string' || typeof value === 'number') return String(value);
  if (!Array.isArray(value)) return undefined;
  if (value.length > 0 && value.every(isRange)) return value.map(rangeText).join('; ');
  const items = value.map(words);
  return items.includes(undefined) || value.some(Array.isArray) ? undefined : items.join(', ');
}

const text = (value: unknown) => words(value) ?? JSON.stringify(value);

const Empty = () => <Text c="dimmed" size="sm">{t('changes.empty')}</Text>;

function Value({ value, json, className }: { value: unknown; json: boolean; className: string }) {
  if (value === undefined) return <Text c="dimmed" size="sm">{t('changes.notSet')}</Text>;
  if (empty(value) && !json) return <Empty />;
  const plain = !json && words(value) !== undefined;
  return <Code className={className} style={wrap} ff={plain ? 'inherit' : undefined}>{plain ? text(value) : JSON.stringify(value)}</Code>;
}

const Order = ({ names }: { names: unknown }) => (empty(names) ? <Empty /> : <List type="ordered" size="sm">{(names as string[]).map((name, index) => <List.Item key={index} style={wrap}>{name}</List.Item>)}</List>);

// What happened to a secret; its version tells that it changed, and nothing tells its value.
function secretChange(before: unknown, after: unknown) {
  const set = (value: unknown) => isSecret(value) && value.isSet;
  if (set(before) && set(after)) return t('changes.secret.changed');
  if (!set(before) && !set(after)) return t('changes.notSet');
  return set(after) ? t('changes.secret.set') : t('changes.secret.removed');
}

// One object of the review before an apply: what it is, each value of it that changes, and its JSON behind Details.
export function ChangedObject({ item, names }: { item: ObjectDifference; names: Map<string, string> }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const object = item.type ? t('changes.object.named', { type: item.type, name: item.label }) : item.label;
  const shown = (value: unknown, field = '') => resolveReferences(value, names, item.collection, field);
  const order = item.id === item.collection && Array.isArray(item.before ?? item.after);
  const sides = (before: ReactNode, after: ReactNode) => (
    <>
      <Table.Td data-label={t('changes.column.now')}>{before}</Table.Td>
      <Table.Td data-label={t('changes.column.after')}>{after}</Table.Td>
    </>
  );
  const json = (value: unknown, className: string) => <Code block className={className} style={wrap}>{JSON.stringify(shown(value), null, 2)}</Code>;
  return (
    <div role="group" aria-label={t(`changes.kind.label.${item.kind}`, { object })}>
      <Group gap="xs">
        <Badge variant="light" color="gray">{t(`changes.kind.${item.kind}`)}</Badge>
        <Text fw={600} style={wrap}>{item.label}</Text>
        {item.type && <Text size="sm" c="dimmed">{item.type}</Text>}
        <Button size="compact-sm" variant="subtle" aria-expanded={open} aria-controls={id} aria-label={t('changes.details.of', { object })} onClick={() => setOpen(!open)}>{t('changes.details')}</Button>
      </Group>
      {/* Settings have no name that says it all: what is saved first is what changes. */}
      {(item.kind === 'changed' || !item.type) && (
        <Table withTableBorder className="data-table">
          <Table.Thead><Table.Tr>{!order && <Table.Th>{t('changes.column.field')}</Table.Th>}<Table.Th>{t('changes.column.now')}</Table.Th><Table.Th>{t('changes.column.after')}</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {order ? <Table.Tr style={{ verticalAlign: 'top' }}>{sides(<Order names={shown(item.before)} />, <Order names={shown(item.after)} />)}</Table.Tr> : fieldChanges(item.before, item.after).map(({ field, place, before, after }, index) => {
              // Two values that read the same show as they are stored.
              const [now, next] = [shown(before, field), shown(after, field)];
              const same = now !== undefined && next !== undefined && text(now) === text(next);
              return (
                <Table.Tr key={index}>
                  <Table.Td><Text ff="monospace" size="sm" style={{ overflowWrap: 'break-word' }}>{place.map((part) => shown(part, 'entries.ref')).join(' › ') || t('changes.wholeValue')}</Text></Table.Td>
                  {isSecret(before ?? after)
                    ? <Table.Td colSpan={2}><Text c="dimmed" size="sm">{secretChange(before, after)}</Text></Table.Td>
                    : sides(<Value className="diff-old" json={same} value={same ? before : now} />, <Value className="diff-new" json={same} value={same ? after : next} />)}
                </Table.Tr>
              );
            })}
          </Table.Tbody>
        </Table>
      )}
      <div id={id} hidden={!open}>
        {open && (item.kind === 'changed' ? (
          <SimpleGrid cols={{ base: 1, sm: 2 }} mt="xs">
            <div><Text size="sm" fw={600}>{t('changes.column.now')}</Text>{json(item.before, 'diff-old')}</div>
            <div><Text size="sm" fw={600}>{t('changes.column.after')}</Text>{json(item.after, 'diff-new')}</div>
          </SimpleGrid>
        ) : json(item.after ?? item.before, item.kind === 'created' ? 'diff-new' : 'diff-old'))}
      </div>
    </div>
  );
}
