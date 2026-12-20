import { Checkbox, Group, Stack, Text } from '@mantine/core';
import { useId, type ReactNode } from 'react';
import { t } from '../i18n';
import { segmentHosts } from '../metricsEdit';
import type { Segment, Zone } from '../types';
import { zoneColorMap } from '../zones';
import { ZoneBadge } from './ZoneBadge';

interface SegmentCheckboxesProps {
  label: string;
  labelHidden?: boolean;
  description: string;
  segments: Segment[];
  zones: Zone[];
  value: string[];
  // Listed but no longer a segment, so it can be unchecked.
  missing: string[];
  empty?: ReactNode;
  error?: string;
  onChange(ids: string[]): void;
}

// SegmentCheckboxes picks the segments a service listens on, each with the addresses it would answer at.
export function SegmentCheckboxes({ label, labelHidden, description, segments, zones, value, missing, empty, error, onChange }: SegmentCheckboxesProps) {
  const id = useId();
  const zoneName = new Map(zones.map((z) => [z.id, z.name]));
  const zoneColors = zoneColorMap(zones);
  return (
    <Checkbox.Group label={label} labelProps={labelHidden ? { className: 'visually-hidden' } : undefined} description={description} value={value}
      error={error} errorProps={{ role: 'alert' }} onChange={onChange}>
      <Stack gap="xs" mt="xs">
        {segments.length === 0 && missing.length === 0 && empty}
        {segments.map((s) => {
          const { addresses, dynamic } = segmentHosts(s);
          const zone = zoneName.get(s.zone) || s.zone;
          const hosts = addresses.length > 0 || dynamic ? `${id}-${s.id}` : undefined;
          return (
            <Group key={s.id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
              <Checkbox
                value={s.id}
                aria-label={zone ? `${s.name} (${zone})` : s.name}
                aria-describedby={hosts}
                label={<><Text span fw={600} size="sm" mr="xs">{s.name}</Text><ZoneBadge name={zone} color={zoneColors.get(s.zone)} /></>}
              />
              {hosts && (
                <Group id={hosts} gap="xs" wrap="wrap">
                  {addresses.length > 0 && <Text size="xs" c="dimmed" ff="monospace" className="metrics-url">{addresses.join(', ')}</Text>}
                  {dynamic && <Text size="xs" c="dimmed">{t('metrics.listen.dynamic')}</Text>}
                </Group>
              )}
            </Group>
          );
        })}
        {missing.map((id) => (
          <Group key={id} justify="space-between" align="center" wrap="wrap" className="dhcp-repeat-row">
            <Checkbox value={id} aria-label={t('metrics.missing', { id })} label={<Text span fw={600} size="sm" ff="monospace">{id}</Text>} />
            <Text size="xs" className="warning-text">{t('metrics.listen.missing')}</Text>
          </Group>
        ))}
      </Stack>
    </Checkbox.Group>
  );
}
