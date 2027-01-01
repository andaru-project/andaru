import { Badge, Button, Table, Text } from '@mantine/core';
import { Fragment, type ReactNode, useId, useState } from 'react';
import { t } from '../i18n';

// An entry that is said in words, with the raw line behind a button, or as the raw line alone when there are none.
export function LogRow({ time, message, words, offerRaw = Boolean(words) }: { time: string; message: string; words?: ReactNode; offerRaw?: boolean }) {
  const [open, setOpen] = useState(false);
  const rawId = useId();
  const raw = <Text size="sm" ff="monospace" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{message}</Text>;
  return (
    <Table.Tr>
      <Table.Td data-label={t('logs.column.time')} className="tabular" style={{ whiteSpace: 'nowrap' }}>{time}</Table.Td>
      <Table.Td data-label={t('logs.column.happened')}>
        {words ?? raw}
        {open && <div id={rawId}>{raw}</div>}
      </Table.Td>
      <Table.Td className="row-actions">
        {offerRaw && <Button size="compact-xs" variant="default" aria-expanded={open} aria-controls={open ? rawId : undefined} aria-label={t('logs.packet.rawOf', { time })} onClick={() => setOpen(!open)}>{t('logs.packet.raw')}</Button>}
      </Table.Td>
    </Table.Tr>
  );
}

// What happened, and what more is known of it. A part that is not known is left out. A gray badge has a border, as its gray
// is almost that of every second row.
export function LogWords({ badge, color, parts }: { badge: ReactNode; color: string; parts: ReactNode[] }) {
  return (
    <Text size="sm" component="div" style={{ overflowWrap: 'anywhere' }}>
      {badge && <Badge size="sm" className="plain-badge" variant="light" color={color} mr="xs" style={color === 'gray' ? { borderColor: 'currentColor' } : undefined}>{badge}</Badge>}
      {parts.filter(Boolean).map((part, index) => <Fragment key={index}>{index > 0 && ' · '}{part}</Fragment>)}
    </Text>
  );
}
