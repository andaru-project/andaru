// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  NumberInput,
  Paper,
  Select,
  Stack,
  Text,
  TextInput,
  Title,
} from '@mantine/core';
import { use, useRef, useState } from 'react';
import {
  api,
  type Device,
  type DiagnosticResult,
  type NetplaneEvent,
} from '../api';
import { engineText, t } from '../../i18n';
import { PartNotice } from '../components/Reading';
import { emptyText, FailedReadsContext, unreadForDevices, useUnread } from '../reading';
import { formatTime, useTimeZone } from '../../timezone';

interface Props {
  devices: Device[];
  devicesRead: boolean;
  events: NetplaneEvent[];
  sseConnected: boolean;
  canRunDiagnostics?: boolean;
}

export function DiagnosticsScreen({
  devices,
  devicesRead,
  events,
  sseConnected,
  canRunDiagnostics = true,
}: Props) {
  const timeZone = useTimeZone();
  const [diagKind, setDiagKind] = useState<string>('fdb_lookup');
  const [chosen, setChosen] = useState<Pick<Device, 'id' | 'target_version'> | null>(null);
  const [diagTarget, setDiagTarget] = useState('');
  const [pingCount, setPingCount] = useState<number | string>(3);
  const [diagBusy, setDiagBusy] = useState(false);
  const busyRef = useRef(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  // Only the last result, and only while this page is open: neither the server nor the app keeps any.
  const [result, setResult] = useState<DiagnosticResult | null>(null);
  const summary = result?.summary ? engineText(result.summary).trim() : '';
  const error = result?.error ? engineText(result.error).trim() : '';

  const capableDevices = devices.filter((d) => d.capabilities.includes(`cap:diag_${diagKind}`));

  const { failed } = use(FailedReadsContext);
  const unread = unreadForDevices(useUnread());
  const noDevice = !devicesRead
    ? t(failed.state ? 'netplane.reading.notRead' : 'netplane.diagnostics.run.device.notYet')
    : unread.some((u) => !u.failed) ? t('netplane.diagnostics.run.device.notYet') : emptyText(unread, devices, t('netplane.diagnostics.run.device.none', { kind: diagKind }));

  // Its target may have been pointed at another device since, which then has the same id.
  const found = devices.find((d) => d.id === chosen?.id);
  const device = found?.target_version === chosen?.target_version ? found : undefined;

  // Enter in the target field and the Run button both go through runDiag, so it owns the checks.
  const canRun = canRunDiagnostics && diagTarget.trim() !== '' && (diagKind === 'fdb_lookup' || device);

  const runDiag = async () => {
    if (!canRun || busyRef.current) return;
    busyRef.current = true;
    setDiagBusy(true);
    setDiagError(null);
    setResult(null);
    try {
      const params: Record<string, string> | undefined =
        diagKind === 'ping' && typeof pingCount === 'number' && pingCount >= 1 && pingCount <= 10
          ? { count: String(pingCount) }
          : undefined;
      setResult(await api.runDiagnostic({
        kind: diagKind,
        device_id: device?.id,
        target_version: device?.target_version,
        target: diagTarget.trim(),
        params,
      }));
    } catch (e) {
      setDiagError(e instanceof Error ? e.message : String(e));
    } finally {
      busyRef.current = false;
      setDiagBusy(false);
    }
  };

  return (
    <Stack gap="md">
      <div>
        <Title order={2} size="h3">{t('netplane.diagnostics.title')}</Title>
        <Text size="sm" c="dimmed">
          {t('netplane.diagnostics.description')}
        </Text>
      </div>

      {/* Of the number of VLAN issues, and what is said of the devices, above every page. */}
      <PartNotice parts={['state', 'flow']} only="before" />

      <div className="np-grid-2-md">
        <Card withBorder radius="md" p="md">
          <Title order={4} size="h5" mb="sm">{t('netplane.diagnostics.run.title')}</Title>
          <Stack gap="xs">
            {diagError && <Alert color="red" title={t('netplane.diagnostics.run.failed')}>{diagError}</Alert>}
            <Select
              label={t('netplane.diagnostics.run.type')}
              value={diagKind}
              onChange={(v) => {
                const kind = v ?? 'fdb_lookup';
                setDiagKind(kind);
                setDiagError(null);
                if (!device?.capabilities.includes(`cap:diag_${kind}`)) setChosen(null);
              }}
              data={[
                { value: 'fdb_lookup', label: t('netplane.diagnostics.run.kind.fdbLookup') },
                { value: 'ping', label: t('netplane.diagnostics.run.kind.ping') },
                { value: 'traceroute', label: t('netplane.diagnostics.run.kind.traceroute') },
              ]}
            />
            {diagKind !== 'fdb_lookup' && (
              <Select
                label={t('netplane.diagnostics.run.device')}
                placeholder={capableDevices.length > 0 ? t('netplane.diagnostics.run.device.placeholder') : noDevice}
                value={device?.id ?? null}
                error={found && !device && t('netplane.diagnostics.run.device.changed')}
                onChange={(v) => {
                  setChosen(devices.find((d) => d.id === v) ?? null);
                  setDiagError(null);
                }}
                data={capableDevices.map((d) => ({ value: d.id, label: `${d.name} (${d.driver})` }))}
              />
            )}
            {diagKind !== 'fdb_lookup' && <PartNotice parts={['state']} only="none" />}
            <TextInput
              label={diagKind === 'fdb_lookup' ? t('netplane.diagnostics.run.target.lookup') : t('netplane.diagnostics.run.target.device')}
              value={diagTarget}
              onChange={(e) => setDiagTarget(e.currentTarget.value)}
              placeholder={t('netplane.diagnostics.run.target.placeholder')}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void runDiag();
              }}
            />
            {diagKind === 'ping' && (
              <NumberInput
                label={t('netplane.diagnostics.run.probeCount')}
                min={1}
                max={10}
                value={pingCount}
                onChange={setPingCount}
              />
            )}
            <Button
              loading={diagBusy}
              disabled={!canRun}
              onClick={() => void runDiag()}
            >
              {t('netplane.diagnostics.run.run')}
            </Button>
          </Stack>

          {result && (
            <Paper withBorder p="xs" radius="sm" mt="lg">
              <Group justify="space-between" wrap="wrap" gap="xs">
                <Text size="xs" fw={700} ff="monospace">
                  {result.kind} · {result.target}
                  {result.device_id ? ` @ ${result.device_id}` : ''}
                </Text>
                <Group gap={6}>
                  <Text size="xs" c="dimmed" ff="monospace">{t('netplane.diagnostics.result.duration', { ms: result.duration_ms })}</Text>
                  <Badge size="xs" color={result.ok ? 'green' : 'red'}>{result.ok ? t('netplane.diagnostics.result.ok') : t('netplane.diagnostics.result.fail')}</Badge>
                </Group>
              </Group>
              {summary && <Text size="xs" mt={4}>{summary}</Text>}
              {error && <Text size="xs" className="error-text" mt={2}>{error}</Text>}
              {result.raw_output && <Code block mt={6} fz="xs">{result.raw_output}</Code>}
            </Paper>
          )}
        </Card>

        <Card withBorder radius="md" p="md">
          <Group justify="space-between" mb="sm">
            <Title order={4} size="h5">{t('netplane.diagnostics.events.title')}</Title>
            <Badge size="xs" variant="dot" color={sseConnected ? 'green' : 'gray'}>
              {sseConnected ? t('netplane.diagnostics.events.connected') : t('netplane.diagnostics.events.connecting')}
            </Badge>
          </Group>
          <Stack gap="xs">
            {events.map((ev) => {
              const summary = ev.summary ? engineText(ev.summary).trim() : '';
              return (
                <Paper key={ev.id} withBorder p="xs" radius="sm">
                  <Group justify="space-between" wrap="wrap" gap="xs">
                    <Badge
                      size="xs"
                      variant="light"
                      ff="monospace"
                      color={ev.severity === 'crit' ? 'red' : ev.severity === 'warn' ? 'yellow' : 'blue'}
                    >
                      {ev.type}
                    </Badge>
                    <Text size="xs" c="dimmed" ff="monospace">
                      {formatTime(ev.timestamp, timeZone)}
                    </Text>
                  </Group>
                  {summary && <Text size="xs" mt={4}>{summary}</Text>}
                </Paper>
              );
            })}
            {events.length === 0 && (
              <Text c="dimmed" size="sm">{t('netplane.diagnostics.events.waiting')}</Text>
            )}
          </Stack>
        </Card>
      </div>
    </Stack>
  );
}
