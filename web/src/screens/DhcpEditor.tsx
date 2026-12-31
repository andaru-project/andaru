import { Alert, Button, Checkbox, Drawer, Fieldset, Group, NativeSelect, Stack, Switch, Text, TextInput } from '@mantine/core';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError, saveFailure } from '../api';
import {
  checkDhcp4, checkDhcp6, dhcp4Payload, dhcp6Payload, dhcpErrors, dhcpOptionTypes, draft4Of, draft6Of, formatLeaseTime, isDelegatedIpv6, newRowKey, optionPlaceholder, parseDecimalInt, pruneDhcp4Draft, pruneDhcp6Draft, raModeOf, servedIpv4, servedIpv6Static, type Dhcp4Draft, type Dhcp6Draft, type DhcpCommonDraft, type DhcpOptionDraft,
} from '../dhcpEdit';
import { dnsListenAddresses } from '../dnsEdit';
import { t } from '../i18n';
import type { Dhcp4Entry, Dhcp6Entry, DhcpOptionType, SavedObject, Segment, Snapshot } from '../types';
import { SaveAlert } from './SaveAlert';

export type DhcpEditorTarget =
  | { family: 'v4'; segment: Segment; snapshot: Snapshot; saved?: SavedObject<Dhcp4Entry> }
  | { family: 'v6'; segment: Segment; snapshot: Snapshot; saved?: SavedObject<Dhcp6Entry> };

interface DhcpEditorProps {
  target: DhcpEditorTarget;
  onClose(): void;
  onSessionLost(): void;
  onAbandoned(message: string): void;
  onSaveV4(value: Omit<Dhcp4Entry, 'id'>, saved?: SavedObject<Dhcp4Entry>): Promise<void>;
  onDeleteV4(id: string, version: string): Promise<void>;
  onSaveV6(value: Omit<Dhcp6Entry, 'id'>, saved?: SavedObject<Dhcp6Entry>): Promise<void>;
  onDeleteV6(id: string, version: string): Promise<void>;
}

const mono = { input: 'mono-input' };

// Example values shown as placeholders: addresses and names, not prose.
const example = {
  rangeFirst6: 'fd00:1::1000',
  suffixLast: '::1fff',
  rangeLast6: 'fd00:1::1fff',
  dns6: 'fd00:1::1',
  search: 'home.arpa, lab.example',
  ntp6: 'fd00:1::123',
  poolPrefix: 'fd00:beef:1::/48',
  excludedPrefix: 'fd00:beef:1:ff::/64',
  duid: '00:01:00:01:aa:bb:cc:dd:ee:ff',
  address6: 'fd00:1::10',
  delegatedPrefix: 'fd00:beef:1:100::/56',
  hostname: 'nas',
  bootFile: 'pxelinux.0',
};

function hasAdvancedErrors(errors: Map<string, string>): boolean {
  for (const key of errors.keys()) {
    if (key === 'nextServer' || key === 'bootFileName' || key.startsWith('options/')) return true;
  }
  return false;
}

function CustomOptionsSection({
  family,
  options,
  errors,
  onChange,
}: {
  family: 'v4' | 'v6';
  options: DhcpOptionDraft[];
  errors: Map<string, string>;
  onChange(next: DhcpOptionDraft[]): void;
}) {
  const update = (index: number, patch: Partial<DhcpOptionDraft>) => {
    onChange(options.map((item, i) => (i === index ? { ...item, ...patch } : item)));
  };
  const changeType = (index: number, nextType: DhcpOptionType) => {
    const current = options[index];
    const data = nextType === 'boolean' && current.data !== 'true' && current.data !== 'false' ? 'true' : current.data;
    update(index, { type: nextType, data });
  };

  return (
    <Stack gap="xs">
      <Group justify="space-between" align="center">
        <div>
          <Text size="sm" fw={600}>{t('dhcp.editor.options.title')}</Text>
          <Text size="xs" c="dimmed">
            {family === 'v4' ? t('dhcp.editor.options.codes4') : t('dhcp.editor.options.codes6')}
          </Text>
        </div>
        <Button
          size="compact-xs"
          variant="light"
          onClick={() => onChange([...options, { key: newRowKey(), code: '', type: 'string', data: '', alwaysSend: false }])}
        >
          {t('dhcp.editor.options.add')}
        </Button>
      </Group>
      {options.length === 0 && <Text size="xs" c="dimmed">{t('dhcp.editor.options.none')}</Text>}
      {options.map((opt, i) => (
        <Stack key={opt.key} gap="xs" className="dhcp-repeat-row">
          <Group align="flex-start" gap="xs" wrap="wrap">
            <TextInput
              w="5.5rem"
              classNames={mono}
              label={t('dhcp.editor.options.code')}
              inputMode="numeric"
              placeholder={family === 'v4' ? '252' : '200'}
              value={opt.code}
              error={errors.get(`options/${i}/code`)}
              onChange={(e) => update(i, { code: e.currentTarget.value })}
            />
            <NativeSelect
              w="9.5rem"
              label={t('dhcp.editor.options.type')}
              data={dhcpOptionTypes}
              value={opt.type}
              onChange={(e) => changeType(i, e.currentTarget.value as DhcpOptionType)}
            />
            {opt.type === 'boolean' ? (
              <NativeSelect
                className="grow"
                label={t('dhcp.editor.options.value')}
                data={['true', 'false']}
                value={opt.data === 'false' ? 'false' : 'true'}
                error={errors.get(`options/${i}/data`)}
                onChange={(e) => update(i, { data: e.currentTarget.value })}
              />
            ) : (
              <TextInput
                className="grow"
                classNames={mono}
                label={t('dhcp.editor.options.value')}
                placeholder={optionPlaceholder(opt.type, family)}
                value={opt.data}
                error={errors.get(`options/${i}/data`)}
                onChange={(e) => update(i, { data: e.currentTarget.value })}
              />
            )}
          </Group>
          <Group justify="space-between" align="center">
            <Checkbox
              size="xs"
              label={t('dhcp.editor.options.alwaysSend')}
              checked={opt.alwaysSend}
              onChange={(e) => update(i, { alwaysSend: e.currentTarget.checked })}
            />
            <Button
              size="compact-xs"
              variant="subtle"
              color="red"
              aria-label={t('dhcp.editor.options.remove', { index: i + 1 })}
              onClick={() => onChange(options.filter((_, idx) => idx !== i))}
            >
              {t('dhcp.editor.remove')}
            </Button>
          </Group>
        </Stack>
      ))}
    </Stack>
  );
}

export function DhcpEditor({
  target, onClose, onSessionLost, onAbandoned, onSaveV4, onDeleteV4, onSaveV6, onDeleteV6,
}: DhcpEditorProps) {
  const { snapshot } = target;
  const isV4 = target.family === 'v4';
  const delegated = !isV4 && isDelegatedIpv6(target.segment);
  const [draft4, setDraft4] = useState<Dhcp4Draft>(() => draft4Of(isV4 ? target.saved?.value : undefined, target.segment));
  const [draft6, setDraft6] = useState<Dhcp6Draft>(() => draft6Of(!isV4 ? target.saved?.value : undefined, target.segment));
  const set4 = (patch: Partial<Dhcp4Draft>) => setDraft4((d) => ({ ...d, ...patch }));
  const set6 = (patch: Partial<Dhcp6Draft>) => setDraft6((d) => ({ ...d, ...patch }));
  const common: DhcpCommonDraft = isV4 ? draft4 : draft6;
  const setCommon = (patch: Partial<DhcpCommonDraft>) => (isV4 ? set4(patch) : set6(patch));
  const updateCommon = (fn: (d: DhcpCommonDraft) => Partial<DhcpCommonDraft>) => {
    if (isV4) setDraft4((d) => ({ ...d, ...fn(d) }));
    else setDraft6((d) => ({ ...d, ...fn(d) }));
  };

  const [advancedOpen, setAdvancedOpen] = useState(() => (isV4
    ? Boolean(draft4.nextServer || draft4.bootFileName || draft4.options.length > 0)
    : draft6.options.length > 0));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const [disabling, setDisabling] = useState(false);

  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  const failureRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const keepRef = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.scrollIntoView?.({ block: 'center' });
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errorFocusTick]);
  useEffect(() => { if (disabling) keepRef.current?.focus(); }, [disabling]);

  const localDomain = snapshot.value.dns?.localDomain || 'home.arpa';
  const v4Info = isV4 ? servedIpv4(target.segment) : null;
  const v6Static = !isV4 ? servedIpv6Static(target.segment) : null;
  const dnsServes = Boolean(snapshot.value.dns?.segments.includes(target.segment.id));
  // The address that a blank field hands out: the one that DNS answers on in this segment, if any.
  const dnsAddress = dnsServes ? dnsListenAddresses(target.segment).find((a) => a.includes(':') !== isV4) : undefined;
  const raMode = !isV4 ? raModeOf(target.segment) : 'disabled';
  const showRaWarning = !isV4 && draft6.ranges.some((r) => r.first.trim() || r.last.trim()) && raMode !== 'managed' && raMode !== 'assisted';
  const showNoDnsWarning = isV4 && !dnsServes && !draft4.dnsServers.trim();

  function showValidationErrors(fields: Map<string, string>) {
    setErrors(fields);
    if (hasAdvancedErrors(fields)) setAdvancedOpen(true);
    if (fields.size > 0) setErrorFocusTick((n) => n + 1);
  }

  async function runSave(action: () => Promise<void>) {
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      await action();
      if (open.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      const noun = isV4 ? t('dhcp.noun.v4Server') : t('dhcp.noun.v6Server');
      if (!open.current) return onAbandoned(saveFailure(error, new Map(), noun));
      const fields = dhcpErrors(error);
      showValidationErrors(fields);
      setFailure(saveFailure(error, fields, noun));
    } finally {
      if (open.current) setBusy(false);
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (isV4) {
      const pruned = pruneDhcp4Draft(draft4);
      setDraft4(pruned);
      const found = checkDhcp4(pruned);
      if (found.size > 0) {
        showValidationErrors(found);
        setFailure('');
        return;
      }
      const payload = dhcp4Payload(pruned, target.segment.id, target.saved?.value);
      void runSave(() => onSaveV4(payload, target.saved));
    } else {
      const pruned = pruneDhcp6Draft(draft6);
      setDraft6(pruned);
      const found = checkDhcp6(pruned, delegated);
      if (found.size > 0) {
        showValidationErrors(found);
        setFailure('');
        return;
      }
      const payload = dhcp6Payload(pruned, target.segment.id, delegated, target.saved?.value);
      void runSave(() => onSaveV6(payload, target.saved));
    }
  }

  function confirmDisable() {
    if (!target.saved) return;
    if (!disabling) {
      setDisabling(true);
      return;
    }
    const { value, version } = target.saved;
    void runSave(() => (isV4 ? onDeleteV4(value.id, version) : onDeleteV6(value.id, version)));
  }

  const family = isV4 ? 'DHCPv4' : 'DHCPv6';
  const title = `${family}: ${target.segment.name}`;
  const subtitle = isV4
    ? (v4Info ? t('dhcp.editor.subtitle.subnet', { subnet: v4Info.subnet, address: v4Info.own }) : t('dhcp.editor.subtitle.static4'))
    : delegated
      ? t('dhcp.editor.subtitle.delegated', { subnet: target.segment.addressing.ipv6.subnetId ?? '0' })
      : (v6Static ? t('dhcp.editor.subtitle.static6Prefix', { prefix: v6Static.prefix }) : t('dhcp.editor.subtitle.static6'));

  const leaseNum = parseDecimalInt(common.leaseTime);
  const leasePreview = Number.isInteger(leaseNum) && leaseNum >= 300 && leaseNum <= 604800
    ? `=${formatLeaseTime(leaseNum)}`
    : '300–604800';

  return (
    <Drawer opened onClose={onClose} position="right" size="lg" title={title} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          <Text size="sm" c="dimmed" ff="monospace">{subtitle}</Text>
          {failure && <SaveAlert ref={failureRef} title={t('dhcp.editor.saveFailed', { family })}>{failure}</SaveAlert>}
          {!target.saved && (
            <Text size="sm" c="dimmed">{t('dhcp.editor.draftNote')}</Text>
          )}
          {showNoDnsWarning && (
            <Alert color="yellow" title={t('dhcp.editor.noDns.title')}>
              {t('dhcp.editor.noDns.text')}
            </Alert>
          )}
          {showRaWarning && (
            <Alert color="yellow" title={t('dhcp.editor.ra.title')}>
              {t('dhcp.editor.ra.text', { mode: raMode })}
            </Alert>
          )}

          <Fieldset variant="unstyled" disabled={busy || disabling}>
            <Stack>
              <Fieldset legend={t('dhcp.editor.pool.legend')}>
                <Stack gap="xs">
                  <Group align="flex-start" wrap="wrap">
                    <TextInput
                      className="grow"
                      data-autofocus
                      label={t('dhcp.editor.pool.name')}
                      maxLength={128}
                      required
                      value={common.name}
                      error={errors.get('name')}
                      onChange={(e) => setCommon({ name: e.currentTarget.value })}
                    />
                    <TextInput
                      w="10rem"
                      classNames={mono}
                      label={t('dhcp.editor.pool.leaseTime')}
                      description={leasePreview}
                      inputMode="numeric"
                      required
                      value={common.leaseTime}
                      error={errors.get('leaseTime')}
                      onChange={(e) => setCommon({ leaseTime: e.currentTarget.value })}
                    />
                  </Group>

                  <Group justify="space-between" align="center" mt={4}>
                    <div>
                      <Text size="sm" fw={600}>{delegated ? t('dhcp.editor.pool.suffixRanges') : t('dhcp.editor.pool.dynamicRanges')}</Text>
                      {delegated && <Text size="xs" c="dimmed">{t('dhcp.editor.pool.suffixHint')}</Text>}
                    </div>
                    <Button
                      size="compact-xs"
                      variant="light"
                      onClick={() => updateCommon((d) => ({ ranges: [...d.ranges, { key: newRowKey(), first: '', last: '' }] }))}
                    >
                      {t('dhcp.editor.pool.addRange')}
                    </Button>
                  </Group>
                  {errors.get('ranges') && <Text size="xs" className="error-text">{errors.get('ranges')}</Text>}
                  {common.ranges.length === 0 && !isV4 && (
                    <Text size="xs" c="dimmed">{t('dhcp.editor.pool.noRanges6')}</Text>
                  )}
                  {common.ranges.map((rg, i) => (
                    <Stack key={rg.key} gap={4}>
                      <Group align="flex-start" gap="xs" wrap="wrap">
                        <TextInput
                          className="grow"
                          classNames={mono}
                          label={i === 0 ? t('dhcp.editor.pool.first') : undefined}
                          aria-label={t('dhcp.editor.pool.rangeFirst', { index: i + 1 })}
                          placeholder={isV4 ? '192.168.1.100' : delegated ? '::1000' : example.rangeFirst6}
                          value={rg.first}
                          error={errors.get(`ranges/${i}/first`) ?? (errors.get(`ranges/${i}`) ? ' ' : undefined)}
                          onChange={(e) => {
                            const first = e.currentTarget.value;
                            updateCommon((d) => ({ ranges: d.ranges.map((item, idx) => (idx === i ? { ...item, first } : item)) }));
                          }}
                        />
                        <TextInput
                          className="grow"
                          classNames={mono}
                          label={i === 0 ? t('dhcp.editor.pool.last') : undefined}
                          aria-label={t('dhcp.editor.pool.rangeLast', { index: i + 1 })}
                          placeholder={isV4 ? '192.168.1.254' : delegated ? example.suffixLast : example.rangeLast6}
                          value={rg.last}
                          error={errors.get(`ranges/${i}/last`) ?? (errors.get(`ranges/${i}`) ? ' ' : undefined)}
                          onChange={(e) => {
                            const last = e.currentTarget.value;
                            updateCommon((d) => ({ ranges: d.ranges.map((item, idx) => (idx === i ? { ...item, last } : item)) }));
                          }}
                        />
                        {(!isV4 || common.ranges.length > 1) && (
                          <Button
                            size="compact-xs"
                            variant="subtle"
                            color="red"
                            mt={i === 0 ? 28 : 6}
                            aria-label={t('dhcp.editor.pool.removeRange', { index: i + 1 })}
                            onClick={() => updateCommon((d) => ({ ranges: d.ranges.filter((_, idx) => idx !== i) }))}
                          >
                            {t('dhcp.editor.remove')}
                          </Button>
                        )}
                      </Group>
                      {errors.get(`ranges/${i}`) && <Text size="xs" className="error-text">{errors.get(`ranges/${i}`)}</Text>}
                    </Stack>
                  ))}
                </Stack>
              </Fieldset>

              <Fieldset legend={t('dhcp.editor.network.legend')}>
                <Stack gap="xs">
                  {isV4 && (
                    <TextInput
                      classNames={mono}
                      label={t('dhcp.editor.network.gateway')}
                      description={v4Info ? t('dhcp.editor.network.gatewayHintAddress', { address: v4Info.own }) : t('dhcp.editor.network.gatewayHint')}
                      placeholder={v4Info?.own ?? '192.168.1.1'}
                      value={draft4.gateway}
                      error={errors.get('gateway')}
                      onChange={(e) => set4({ gateway: e.currentTarget.value })}
                    />
                  )}
                  <TextInput
                    classNames={mono}
                    label={t('dhcp.editor.network.dns')}
                    description={dnsAddress
                      ? t('dhcp.editor.network.dnsHintServed')
                      : t('dhcp.editor.network.dnsHint')}
                    placeholder={dnsAddress || (isV4 ? '192.168.1.1, 1.1.1.1' : example.dns6)}
                    value={common.dnsServers}
                    error={errors.get('dnsServers')}
                    onChange={(e) => setCommon({ dnsServers: e.currentTarget.value })}
                  />
                  {isV4 && (
                    <TextInput
                      label={t('dhcp.editor.network.domainName')}
                      description={snapshot.value.dns ? t('dhcp.editor.network.domainHintLocal', { domain: localDomain }) : t('dhcp.editor.network.domainHint')}
                      placeholder={localDomain}
                      value={draft4.domainName}
                      error={errors.get('domainName')}
                      onChange={(e) => set4({ domainName: e.currentTarget.value })}
                    />
                  )}
                  <TextInput
                    label={t('dhcp.editor.network.search')}
                    description={isV4
                      ? t('dhcp.editor.network.searchHint4')
                      : snapshot.value.dns ? t('dhcp.editor.network.searchHint6Local', { domain: localDomain }) : t('dhcp.editor.network.searchHint6')}
                    placeholder={example.search}
                    value={common.domainSearch}
                    error={errors.get('domainSearch')}
                    onChange={(e) => setCommon({ domainSearch: e.currentTarget.value })}
                  />
                  <TextInput
                    classNames={mono}
                    label={isV4 ? t('dhcp.editor.network.ntp') : t('dhcp.editor.network.sntp')}
                    description={t('dhcp.editor.network.ntpHint')}
                    placeholder={isV4 ? '192.168.1.1, 192.168.1.2' : example.ntp6}
                    value={common.ntpServers}
                    error={errors.get('ntpServers')}
                    onChange={(e) => setCommon({ ntpServers: e.currentTarget.value })}
                  />
                </Stack>
              </Fieldset>

              {!isV4 && (
                <Fieldset legend={t('dhcp.editor.pd.legend')}>
                  <Stack gap="xs">
                    <Switch
                      label={t('dhcp.editor.pd.enable')}
                      checked={draft6.pdEnabled}
                      onChange={(e) => set6({ pdEnabled: e.currentTarget.checked })}
                    />
                    {draft6.pdEnabled && (
                      delegated ? (
                        <Group align="flex-start" gap="xs" wrap="wrap">
                          <TextInput
                            w="8rem"
                            classNames={mono}
                            label={t('dhcp.editor.pd.subnetId')}
                            placeholder="8"
                            required
                            value={draft6.pdSubnetId}
                            error={errors.get('prefixDelegation/subnetId')}
                            onChange={(e) => set6({ pdSubnetId: e.currentTarget.value })}
                          />
                          <TextInput
                            w="8rem"
                            classNames={mono}
                            label={t('dhcp.editor.pd.poolLength')}
                            inputMode="numeric"
                            placeholder="60"
                            required
                            value={draft6.pdLength}
                            error={errors.get('prefixDelegation/length')}
                            onChange={(e) => set6({ pdLength: e.currentTarget.value })}
                          />
                          <TextInput
                            w="9rem"
                            classNames={mono}
                            label={t('dhcp.editor.pd.delegatedLength')}
                            inputMode="numeric"
                            placeholder="64"
                            required
                            value={draft6.pdDelegatedLength}
                            error={errors.get('prefixDelegation/delegatedLength')}
                            onChange={(e) => set6({ pdDelegatedLength: e.currentTarget.value })}
                          />
                        </Group>
                      ) : (
                        <>
                          <Group align="flex-start" gap="xs" wrap="wrap">
                            <TextInput
                              className="grow"
                              classNames={mono}
                              label={t('dhcp.editor.pd.poolPrefix')}
                              placeholder={example.poolPrefix}
                              required
                              value={draft6.pdPrefix}
                              error={errors.get('prefixDelegation/prefix')}
                              onChange={(e) => set6({ pdPrefix: e.currentTarget.value })}
                            />
                            <TextInput
                              w="9rem"
                              classNames={mono}
                              label={t('dhcp.editor.pd.delegatedLength')}
                              inputMode="numeric"
                              placeholder="56"
                              required
                              value={draft6.pdDelegatedLength}
                              error={errors.get('prefixDelegation/delegatedLength')}
                              onChange={(e) => set6({ pdDelegatedLength: e.currentTarget.value })}
                            />
                          </Group>
                          <TextInput
                            classNames={mono}
                            label={t('dhcp.editor.pd.excluded')}
                            placeholder={example.excludedPrefix}
                            value={draft6.pdExcludedPrefix}
                            error={errors.get('prefixDelegation/excludedPrefix')}
                            onChange={(e) => set6({ pdExcludedPrefix: e.currentTarget.value })}
                          />
                        </>
                      )
                    )}
                    {errors.get('prefixDelegation') && <Text size="xs" className="error-text">{errors.get('prefixDelegation')}</Text>}
                  </Stack>
                </Fieldset>
              )}

              <Fieldset legend={t('dhcp.editor.static.legend')}>
                <Stack gap="xs">
                  <Group justify="space-between" align="center">
                    <Text size="xs" c="dimmed">
                      {isV4
                        ? t('dhcp.editor.static.hint4')
                        : delegated
                          ? t('dhcp.editor.static.hintDelegated')
                          : t('dhcp.editor.static.hint6')}
                    </Text>
                    <Button
                      size="compact-xs"
                      variant="light"
                      onClick={() => (isV4
                        ? setDraft4((d) => ({ ...d, staticLeases: [...d.staticLeases, { key: newRowKey(), mac: '', address: '', hostname: '' }] }))
                        : setDraft6((d) => ({ ...d, staticLeases: [...d.staticLeases, { key: newRowKey(), duid: '', address: '', prefix: '', prefixId: '', hostname: '' }] })))}
                    >
                      {t('dhcp.editor.static.add')}
                    </Button>
                  </Group>
                  {(isV4 ? draft4.staticLeases : draft6.staticLeases).length === 0 && (
                    <Text size="xs" c="dimmed">{t('dhcp.editor.static.none')}</Text>
                  )}
                  {isV4
                    ? draft4.staticLeases.map((lease, i) => (
                      <Group key={lease.key} align="flex-start" gap="xs" wrap="wrap" className="dhcp-repeat-row">
                        <TextInput
                          className="grow"
                          classNames={mono}
                          label={t('dhcp.field.mac')}
                          placeholder="02:00:00:00:00:10"
                          value={lease.mac}
                          error={errors.get(`staticLeases/${i}/mac`)}
                          onChange={(e) => {
                            const mac = e.currentTarget.value;
                            setDraft4((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, mac } : item)) }));
                          }}
                        />
                        <TextInput
                          className="grow"
                          classNames={mono}
                          label={t('dhcp.field.ipv4')}
                          placeholder="192.168.1.10"
                          value={lease.address}
                          error={errors.get(`staticLeases/${i}/address`)}
                          onChange={(e) => {
                            const address = e.currentTarget.value;
                            setDraft4((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, address } : item)) }));
                          }}
                        />
                        <TextInput
                          w="9rem"
                          label={t('dhcp.field.hostname')}
                          placeholder={example.hostname}
                          value={lease.hostname}
                          error={errors.get(`staticLeases/${i}/hostname`)}
                          onChange={(e) => {
                            const hostname = e.currentTarget.value;
                            setDraft4((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, hostname } : item)) }));
                          }}
                        />
                        <Button
                          size="compact-xs"
                          variant="subtle"
                          color="red"
                          mt={28}
                          aria-label={t('dhcp.editor.static.remove', { index: i + 1 })}
                          onClick={() => setDraft4((d) => ({ ...d, staticLeases: d.staticLeases.filter((_, idx) => idx !== i) }))}
                        >
                          {t('dhcp.editor.remove')}
                        </Button>
                      </Group>
                    ))
                    : draft6.staticLeases.map((lease, i) => (
                      <Stack key={lease.key} gap="xs" className="dhcp-repeat-row">
                        <TextInput
                          classNames={mono}
                          label={t('dhcp.field.duid')}
                          placeholder={example.duid}
                          value={lease.duid}
                          error={errors.get(`staticLeases/${i}/duid`)}
                          onChange={(e) => {
                            const duid = e.currentTarget.value;
                            setDraft6((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, duid } : item)) }));
                          }}
                        />
                        <Group align="flex-start" gap="xs" wrap="wrap">
                          <TextInput
                            className="grow"
                            classNames={mono}
                            label={delegated ? t('dhcp.editor.static.suffix') : t('dhcp.field.ipv6')}
                            placeholder={delegated ? '::10' : example.address6}
                            value={lease.address}
                            error={errors.get(`staticLeases/${i}/address`)}
                            onChange={(e) => {
                              const address = e.currentTarget.value;
                              setDraft6((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, address } : item)) }));
                            }}
                          />
                          {delegated ? (
                            <TextInput
                              w="7.5rem"
                              classNames={mono}
                              label={t('dhcp.editor.static.prefixId')}
                              placeholder="1"
                              value={lease.prefixId}
                              error={errors.get(`staticLeases/${i}/prefixId`)}
                              onChange={(e) => {
                                const prefixId = e.currentTarget.value;
                                setDraft6((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, prefixId } : item)) }));
                              }}
                            />
                          ) : (
                            <TextInput
                              className="grow"
                              classNames={mono}
                              label={t('dhcp.field.delegatedPrefix')}
                              placeholder={example.delegatedPrefix}
                              value={lease.prefix}
                              error={errors.get(`staticLeases/${i}/prefix`)}
                              onChange={(e) => {
                                const prefix = e.currentTarget.value;
                                setDraft6((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, prefix } : item)) }));
                              }}
                            />
                          )}
                          <TextInput
                            w="8.5rem"
                            label={t('dhcp.field.hostname')}
                            placeholder={example.hostname}
                            value={lease.hostname}
                            error={errors.get(`staticLeases/${i}/hostname`)}
                            onChange={(e) => {
                              const hostname = e.currentTarget.value;
                              setDraft6((d) => ({ ...d, staticLeases: d.staticLeases.map((item, idx) => (idx === i ? { ...item, hostname } : item)) }));
                            }}
                          />
                        </Group>
                        {errors.get(`staticLeases/${i}`) && <Text size="xs" className="error-text">{errors.get(`staticLeases/${i}`)}</Text>}
                        <Group justify="flex-end">
                          <Button
                            size="compact-xs"
                            variant="subtle"
                            color="red"
                            aria-label={t('dhcp.editor.static.remove', { index: i + 1 })}
                            onClick={() => setDraft6((d) => ({ ...d, staticLeases: d.staticLeases.filter((_, idx) => idx !== i) }))}
                          >
                            {t('dhcp.editor.remove')}
                          </Button>
                        </Group>
                      </Stack>
                    ))}
                </Stack>
              </Fieldset>

              <details className="dhcp-disclosure" open={advancedOpen}>
                <summary onClick={(e) => { e.preventDefault(); setAdvancedOpen((v) => !v); }}>
                  {isV4 ? t('dhcp.editor.advanced.v4') : t('dhcp.editor.advanced.v6')}
                </summary>
                <Stack gap="sm" mt="xs">
                  {isV4 && (
                    <Group align="flex-start" gap="xs" wrap="wrap">
                      <TextInput
                        className="grow"
                        classNames={mono}
                        label={t('dhcp.editor.advanced.nextServer')}
                        placeholder="192.168.1.10"
                        value={draft4.nextServer}
                        error={errors.get('nextServer')}
                        onChange={(e) => set4({ nextServer: e.currentTarget.value })}
                      />
                      <TextInput
                        className="grow"
                        classNames={mono}
                        label={t('dhcp.editor.advanced.bootFile')}
                        maxLength={127}
                        placeholder={example.bootFile}
                        value={draft4.bootFileName}
                        error={errors.get('bootFileName')}
                        onChange={(e) => set4({ bootFileName: e.currentTarget.value })}
                      />
                    </Group>
                  )}
                  <CustomOptionsSection
                    family={target.family}
                    options={common.options}
                    errors={errors}
                    onChange={(options) => setCommon({ options })}
                  />
                </Stack>
              </details>
            </Stack>
          </Fieldset>

          {disabling && (
            <Alert color="red" role="alert" title={t('dhcp.editor.disable.title', { family, segment: target.segment.name })}>
              {t('dhcp.editor.disable.text')}
            </Alert>
          )}

          <Group justify="space-between" className="drawer-actions">
            <div>
              {target.saved && !disabling && (
                <Button variant="subtle" color="red" disabled={busy} onClick={confirmDisable}>{t('dhcp.editor.disable.open')}</Button>
              )}
              {disabling && (
                <Button color="red" loading={busy} onClick={confirmDisable}>{t('dhcp.editor.disable.confirm')}</Button>
              )}
            </div>
            <Group gap="xs">
              <Button ref={keepRef} variant="default" disabled={busy} onClick={() => (disabling ? setDisabling(false) : onClose())}>
                {disabling ? t('dhcp.editor.keep') : t('dhcp.cancel')}
              </Button>
              {!disabling && (
                <Button type="submit" loading={busy}>
                  {target.saved ? t('dhcp.editor.save') : t('dhcp.editor.enable', { family })}
                </Button>
              )}
            </Group>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}
