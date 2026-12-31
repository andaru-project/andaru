// SPDX-License-Identifier: AGPL-3.0-or-later
import { Alert, Anchor, Badge, type BadgeProps, Stack, Text } from '@mantine/core';
import { type ReactNode, use, useState } from 'react';
import { Link } from 'react-router';
import { t } from '../../i18n';
import { ReloadButton } from '../../screens/ReloadButton';
import { formatTimestamp, useTimeZone } from '../../timezone';
import { deviceNames, FailedReadsContext, namedAtMost, type Part, type Reading, readingText, unreadWhole, useUnread } from '../reading';
import { netplanePath } from '../routing';

/** A clock for what is still being read, a warning sign for what could not be. */
export function ReadingMark({ reading }: { reading: Reading }) {
  return (
    <svg width="1em" height="1em" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" style={{ verticalAlign: '-0.125em' }}>
      {reading === 'failed' ? <path d="M8 2.2 14.3 13.4H1.7Z M8 6.6v3 M8 11.5v.1" /> : <><circle cx="8" cy="8" r="6" /><path d="M8 4.8V8l2.2 1.6" /></>}
    </svg>
  );
}

export function ReadingBadge({ reading, text = readingText(reading), compact = false, ...props }: { reading: Reading; text?: string; compact?: boolean } & BadgeProps) {
  return (
    <Badge size="xs" variant="light" color={reading === 'failed' ? 'yellow' : 'gray'} {...props} {...(compact ? { role: 'img', title: text } : { leftSection: <ReadingMark reading={reading} /> })}>
      {compact ? <ReadingMark reading={reading} /> : text}
    </Badge>
  );
}

export function FailedRead({ text, error, first }: { text: string; error: string; first: boolean }) {
  const { retry } = use(FailedReadsContext);
  const [loading, setLoading] = useState(false);
  const reload = () => { setLoading(true); void retry().finally(() => setLoading(false)); };
  return (
    <Alert color={first ? 'red' : 'yellow'} role={first ? 'alert' : 'status'} title={text}>
      <Stack gap="xs" align="flex-start">
        <Text size="sm" style={{ overflowWrap: 'anywhere' }}>{error}</Text>
        <ReloadButton resource={{ loading, reload }}>{t('netplane.reads.retry')}</ReloadButton>
      </Stack>
    </Alert>
  );
}

/** Says, where the data of these parts shows, which of them could not be read. When all failed, AllFailedNotice says it, but
 * not of a list of the targets that still shows. Where data from before and none at all stand in different places, only
 * says which of the two this one is for. */
export function PartNotice({ parts, only }: { parts: Part[]; only?: 'before' | 'none' }) {
  const { failed, all } = use(FailedReadsContext);
  const timeZone = useTimeZone();
  return parts.map((part) => {
    const read = failed[part];
    if (all && !(part === 'targets' && read?.from)) return null;
    if (only && only !== (read?.from ? 'before' : 'none')) return null;
    return read && <FailedRead key={part} error={read.error} first={!read.from} text={read.from ? t(`netplane.reads.${part}Again`, { time: formatTimestamp(read.from, timeZone) }) : t(`netplane.reads.${part}`)} />;
  });
}

export function AllFailedNotice() {
  const { failed, all } = use(FailedReadsContext);
  const timeZone = useTimeZone();
  if (!all) return null;
  const from = [failed.state, failed.topology, failed.flow].flatMap((read) => read?.from ?? []).sort()[0];
  return <FailedRead error={failed.state?.error ?? ''} first={!from} text={from ? t('netplane.reads.allAgain', { time: formatTimestamp(from, timeZone) }) : t('netplane.reads.all')} />;
}

/** The one notice, on all pages, of the devices that were not read. Parts of a reading have their own. */
export function UnreadNotice({ canTurnOff }: { canTurnOff: boolean }) {
  const unread = useUnread();
  const whole = unreadWhole(unread);
  const failed = whole.filter((u) => u.failed);
  const reading = whole.filter((u) => !u.failed);
  const configuration = unread.filter((u) => u.lacks === 'configuration');
  if (failed.length + reading.length + configuration.length === 0) return null;
  const line = (key: string, text: ReactNode) => <Text key={key} size="sm" style={{ overflowWrap: 'anywhere' }}>{text}</Text>;
  const devices = <Anchor component={Link} to={netplanePath('/devices')} inherit>{t('netplane.reading.devicesLink')}</Anchor>;
  const problem = failed.length + configuration.length > 0;
  return (
    <Alert color={problem ? 'yellow' : 'gray'} role="status" icon={<ReadingMark reading={problem ? 'failed' : 'reading'} />}>
      {failed.length > 0 && line('failed', <>
        {t('netplane.reading.failed', { names: deviceNames(failed) })}
        {canTurnOff && failed.some((u) => u.gone) && ` ${t(failed.length === 1 ? 'netplane.reading.gone' : 'netplane.reading.goneOne')}`}
      </>)}
      {configuration.length > 0 && line('configuration', `${t('netplane.reading.configuration', { names: deviceNames(configuration) })} ${t('netplane.reading.configurationEffect')}`)}
      {reading.length > 0 && line('reading', t('netplane.reading.reading', { names: deviceNames(reading) }))}
      {[failed, configuration, reading].some((list) => list.length > namedAtMost) && line('devices', devices)}
    </Alert>
  );
}
