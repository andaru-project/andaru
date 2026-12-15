import { Badge, Group, Stack, Text, VisuallyHidden } from '@mantine/core';
import { useCallback } from 'react';
import type { ApiClient } from '../api';
import { auditActionLabel, auditActorLabel } from '../audit';
import { t } from '../i18n';
import { formatTimestamp, useTimeZone } from '../timezone';
import { usePolledResource } from '../useResource';
import { Loaded } from './Loaded';

const shown = 5;

// The last few events of the security audit, newest first. Reading the log is itself audited, and this widget
// reads it every 10 seconds: a successful read is left out, or the viewer's own reads would take a line. One
// account's repeated reads make one event, so polling does not flood the log; a few more are asked for than
// shown, so the lines are filled after the reads are left out.
export function RecentActivityWidget({ api, onSessionLost }: { api: ApiClient; onSessionLost(): void }) {
  const timeZone = useTimeZone();
  const resource = usePolledResource(useCallback(() => api.listAudit('', shown * 2), [api]), onSessionLost, 10_000);
  return (
    <Loaded resource={resource} what={t('dashboard.activity.what')}>
      {(page) => {
        const events = page.items.filter((event) => !(event.action === 'audit.queried' && event.result === 'success')).slice(0, shown);
        return events.length === 0 ? <Text size="sm" c="dimmed">{t('dashboard.activity.none')}</Text> : (
          <Stack gap="xs">
            {events.map((event) => (
              <div key={event.id}>
                <Group justify="space-between" gap="xs" wrap="nowrap">
                  <Text size="sm" fw={600}>{auditActionLabel(event.action, event.actor)}</Text>
                  {event.result !== 'success' && <Badge size="sm" color="red" variant="light" tt="none">{event.result}</Badge>}
                </Group>
                <Text size="xs" c="dimmed" className="tabular">
                  {formatTimestamp(event.at, timeZone)} · {auditActorLabel(event.actor)}
                  {event.count > 1 && <> · <span aria-hidden="true">×{event.count}</span><VisuallyHidden>{t('dashboard.activity.repeated', { count: event.count })}</VisuallyHidden></>}
                </Text>
              </div>
            ))}
          </Stack>
        );
      }}
    </Loaded>
  );
}
