// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Anchor,
  Badge,
  Card,
  Group,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import {
  formatUptime,
  type NetworkState,
  type VLANFlow,
} from '../api';
import { t } from '../../i18n';
import { DriverBadge } from '../components/Badges';
import { PartNotice, ReadingBadge } from '../components/Reading';
import { emptyText, readingOf, unreadForDevices, unreadForVlans, unreadOf, useUnread } from '../reading';
import { devicePath } from '../routing';
import { findingsForDevice, getSfpAlerts } from '../vlanUtils';

interface Props {
  state: NetworkState | null;
  flow: VLANFlow | null;
}

export function DevicesScreen({ state, flow }: Props) {
  const navigate = useNavigate();
  const unread = useUnread();
  const [query, setQuery] = useState('');

  const devices = useMemo(() => state?.devices ?? [], [state?.devices]);
  const links = state?.links ?? [];
  const findings = flow?.findings ?? [];

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return devices;
    return devices.filter((d) =>
      [d.name, d.driver, d.role, d.model ?? '', d.vendor ?? '', d.mgmt_ip ?? '', d.id]
        .join(' ')
        .toLowerCase()
        .includes(q),
    );
  }, [devices, query]);

  return (
    <Stack gap="md">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="sm">
        <div>
          <Title order={2} size="h3">{t('page.network.devices')}</Title>
          <Text size="sm" c="dimmed">
            {t('netplane.devices.description')}
          </Text>
        </div>
        <TextInput
          size="xs"
          className="np-filter-input"
          placeholder={t('netplane.devices.filter.placeholder')}
          value={query}
          onChange={(e) => setQuery(e.currentTarget.value)}
          aria-label={t('netplane.devices.filter.label')}
        />
      </Group>

      <Card withBorder radius="md" p={0}>
        <PartNotice parts={['state', 'flow']} />
        {state && <Table.ScrollContainer minWidth={0} type="native">
          <Table striped highlightOnHover className="np-data-table">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>{t('netplane.devices.column.name')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.driver')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.role')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.model')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.mgmtIp')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.ports')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.firmware')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.uptime')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.findings')}</Table.Th>
                <Table.Th>{t('netplane.devices.column.status')}</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {filtered.map((d) => {
                const devLinks = links.filter((l) => l.device_id === d.id);
                const up = devLinks.filter((l) => l.link_up).length;
                const devFindings = findingsForDevice(findings, d.id);
                const sfpAlerts = getSfpAlerts(devLinks);
                const reading = readingOf(unreadOf(unreadForVlans(unread), [d.id]));
                const hasUpdate = Boolean(d.firmware.available && d.firmware.available !== d.firmware.current);

                return (
                  <Table.Tr
                    key={d.id}
                    style={{ cursor: 'pointer' }}
                    onClick={() => void navigate(devicePath(d.id))}
                  >
                    <Table.Td fw={700}>
                      <Anchor component={Link} to={devicePath(d.id)} inherit c="inherit" onClick={(e) => e.stopPropagation()}>
                        {d.name}
                      </Anchor>
                    </Table.Td>
                    <Table.Td><DriverBadge driver={d.driver} /></Table.Td>
                    <Table.Td>{d.role}</Table.Td>
                    <Table.Td fz="xs">{d.model || '—'}</Table.Td>
                    <Table.Td ff="monospace" fz="xs">{d.mgmt_ip || '—'}</Table.Td>
                    <Table.Td ff="monospace" fz="xs">
                      {devLinks.length > 0 ? `${up} / ${devLinks.length}` : '—'}
                    </Table.Td>
                    <Table.Td ff="monospace" fz="xs">
                      {d.firmware.current || '—'}
                      {hasUpdate && (
                        <Badge size="xs" variant="light" color="blue" ml={6}>{t('netplane.devices.update')}</Badge>
                      )}
                    </Table.Td>
                    <Table.Td ff="monospace" fz="xs">{formatUptime(d.uptime_sec)}</Table.Td>
                    <Table.Td>
                      <Group gap={4} wrap="wrap">
                        {devFindings.some((f) => f.kind === 'leak') && (
                          <Badge size="xs" variant="light" color="red">{t('netplane.devices.finding.leak')}</Badge>
                        )}
                        {devFindings.some((f) => f.kind === 'dead_end') && (
                          <Badge size="xs" variant="light" color="yellow">{t('netplane.devices.finding.deadEnd')}</Badge>
                        )}
                        {devFindings.some((f) => f.kind === 'tag_mismatch') && (
                          <Badge size="xs" variant="light" color="orange">{t('netplane.devices.finding.mismatch')}</Badge>
                        )}
                        {sfpAlerts.length > 0 && (
                          <Badge size="xs" variant="light" color="yellow">{t('netplane.devices.finding.dom')}</Badge>
                        )}
                        {devFindings.length === 0 && sfpAlerts.length === 0 && (
                          reading === 'read' ? <Text size="xs" c="dimmed">{t('netplane.devices.finding.none')}</Text> : <ReadingBadge reading={reading} />
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" variant="dot" color={d.online ? 'green' : 'red'}>
                        {d.online ? t('netplane.devices.online') : t('netplane.devices.offline')}
                      </Badge>
                    </Table.Td>
                  </Table.Tr>
                );
              })}
              {filtered.length === 0 && (
                <Table.Tr>
                  <Table.Td colSpan={10}>
                    <Text size="sm" c="dimmed">
                      {devices.length === 0 ? emptyText(unreadForDevices(unread), devices, t('netplane.devices.empty')) : t('netplane.devices.noMatch')}
                    </Text>
                  </Table.Td>
                </Table.Tr>
              )}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>}
      </Card>
    </Stack>
  );
}
