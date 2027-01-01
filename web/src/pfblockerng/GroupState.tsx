import { Anchor, Badge, Group, Stack, Text } from '@mantine/core';
import { Link } from 'react-router';
import { engineText, t } from '../i18n';
import { countryNames, someNames } from '../pfbCountries';
import { feedPath, latestCheck, listFailures, type PfbFailure, type PfbGroup, type PfbStatus } from '../pfblockerng';
import { Linked } from '../screens/PfbSettingsForm';
import { formatTimestamp } from '../timezone';
import { categoryName } from './categories';

// failedPart is what failed of a list: a feed or some of its countries or AS numbers, or the list itself.
function failedPart(f: PfbFailure): string {
  if (f.kind === 'feed') return t('pfb.lists.state.feed', { feed: f.name });
  if (f.kind === 'country') return countryNames(f.refs ?? [], 3);
  if (f.kind === 'category') return someNames((f.refs ?? []).map(categoryName), 3);
  return f.kind === 'asn' ? someNames(f.refs ?? [], 3) : t('pfb.failures.wholeList');
}

// GroupState is what a page knows of one list's content: whether it is in force and how far, and what failed. It infers no time:
// Core's check time is the only one it shows.
export function GroupState({ list, status, statusRead, timeZone }: { list: PfbGroup; status?: PfbStatus; statusRead: boolean; timeZone: string }) {
  // Whether a list saved as off still works is the status's to say, as for one that is on.
  if (!statusRead) return null;
  if (!status) return <Text size="sm" c="dimmed">{t('pfb.lists.state.unknown')}</Text>;
  const live = (status.lists ?? []).some((l) => l?.id === list.id);
  if (!list.enabled) return <Text size="sm" c="dimmed">{t(live ? 'pfb.lists.state.offPending' : 'pfb.lists.state.off')}</Text>;
  const failures = listFailures(status, list);
  const checked = latestCheck(status, list);
  const first = !status.update && !checked; // a running Update proves nothing either way
  return (
    <Stack gap={2}>
      {!live ? <Text size="sm">{status.applyPending ? t('pfb.lists.state.confirm') : <Linked text={(place) => t('pfb.lists.state.notApplied', { place })} to="/changes" place={t('nav.changes')} />}</Text>
        : first ? <Text size="sm">{t('pfb.lists.state.first')}</Text> : (
          <>
            {status.waiting && <Text size="sm">{t(status.applyPending ? 'pfb.lists.state.confirm' : 'pfb.lists.state.waits')}</Text>}
            {checked ? <Text size="sm" className="tabular">{t('pfb.lists.state.checked', { time: formatTimestamp(checked, timeZone) })}</Text>
              : !status.waiting && failures.length === 0 && <Text size="sm">{t('pfb.lists.state.inEffect')}</Text>}
          </>
        )}
      {failures.map((f, i) => (
        <Stack key={`${f.kind}/${f.id}/${i}`} gap={0}>
          <Group gap={4} wrap="wrap">
            <Badge size="xs" variant="light" color="red">{t('pfb.lists.state.failed')}</Badge>
            {f.kind === 'feed' ? <Anchor component={Link} to={feedPath(f)} size="xs">{failedPart(f)}</Anchor> : <Text size="xs" c="dimmed">{failedPart(f)}</Text>}
            {f.since && <Text size="xs" c="dimmed" className="tabular">{t('pfb.lists.state.since', { time: formatTimestamp(f.since, timeZone) })}</Text>}
          </Group>
          <Text size="xs">{f.reason ? engineText(f.reason) : t('pfb.failures.noReason')}</Text>
        </Stack>
      ))}
    </Stack>
  );
}
