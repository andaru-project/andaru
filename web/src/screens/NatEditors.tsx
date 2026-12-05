import { Alert, Button, Drawer, Fieldset, Group, MultiSelect, SegmentedControl, Select, Stack, Switch, Text, Textarea, TextInput } from '@mantine/core';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { useDynamicAliasTracker } from '../dynamicAlias';
import { t } from '../i18n';
import {
  addressAliasesForFamily, checkOneToOne, checkPortForward, oneToOneDraftOf, oneToOneErrors, oneToOnePayload, portForwardDraftOf, portForwardErrors, portForwardPayload, type OneToOneDraft, type PortForwardDraft,
} from '../natEdit';
import { type OneToOneNat, type PortForward, type Snapshot } from '../types';
import { zoneColorMap } from '../zones';
import { AliasMultiSelect, AliasSelect } from './AliasPicker';
import { ZonePill, ZoneSelectionPill } from './ZoneBadge';

const mono = { input: 'mono-input' };

interface Option {
  value: string;
  label: string;
}

function withMissingOptions(options: Option[], selected: string[]): Option[] {
  const known = new Set(options.map((o) => o.value));
  const missing = [...new Set(selected)].filter((id) => id && !known.has(id)).map((id) => ({ value: id, label: t('nat.editor.missing', { id }) }));
  return missing.length > 0 ? [...options, ...missing] : options;
}

function useDrawerForm({
  noun, onClose, onSessionLost, onAbandoned,
}: {
  noun: string;
  onClose(): void;
  onSessionLost(): void;
  onAbandoned(message: string): void;
}) {
  const [errors, setErrors] = useState(new Map<string, string>());
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);

  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  const failureRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (!failure) return;
    failureRef.current?.scrollIntoView?.({ block: 'nearest' });
    if (errors.size === 0 || errors.has('')) failureRef.current?.focus?.();
  }, [failure, errors]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.scrollIntoView?.({ block: 'center' });
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errorFocusTick]);

  async function runSubmit(
    validate: () => Map<string, string>,
    send: () => Promise<void>,
    mapErrors: (error: unknown) => Map<string, string>,
  ) {
    if (busy) return;
    const found = validate();
    if (found.size > 0) {
      setErrors(found);
      setFailure('');
      setErrorFocusTick((n) => n + 1);
      return;
    }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      await send();
      if (open.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (!open.current) return onAbandoned(saveFailure(error, new Map(), noun));
      const fields = mapErrors(error);
      setErrors(fields);
      if (fields.size > 0) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, noun));
    } finally {
      if (open.current) setBusy(false);
    }
  }

  return { errors, failure, busy, failureRef, formRef, runSubmit };
}

interface PortForwardEditorProps {
  api: ApiClient;
  entry?: PortForward;
  snapshot: Snapshot;
  onClose(): void;
  onSessionLost(): void;
  onAbandoned(message: string): void;
  onSave(value: Omit<PortForward, 'id'>): Promise<void>;
}

function withSelectedLabels(
  options: Array<{ value: string; label: string }>,
  selected: string[],
  addressById: Map<string, { id: string; name: string }>,
): Array<{ value: string; label: string }> {
  const seen = new Set(options.map((o) => o.value));
  const extra: Array<{ value: string; label: string }> = [];
  for (const id of selected) {
    if (!id || seen.has(id)) continue;
    const found = addressById.get(id);
    if (found) {
      seen.add(id);
      extra.push({ value: found.id, label: found.name });
    }
  }
  return extra.length > 0 ? [...options, ...extra] : options;
}

export function PortForwardEditor({ api, entry, snapshot, onClose, onSessionLost, onAbandoned, onSave }: PortForwardEditorProps) {
  const wanZone = snapshot.value.zones.find((z) => z.name.toLowerCase() === 'wan')?.id ?? snapshot.value.zones[0]?.id;
  const [draft, setDraft] = useState<PortForwardDraft>(() => portForwardDraftOf(entry, wanZone));
  const { errors, failure, busy, failureRef, formRef, runSubmit } = useDrawerForm({ noun: t('nat.forward.noun'), onClose, onSessionLost, onAbandoned });

  const patch = (next: Partial<PortForwardDraft>) => setDraft((prev) => ({ ...prev, ...next }));
  const baseZones = snapshot.value.zones.map((z) => ({ value: z.id, label: z.name }));
  const zoneColors = zoneColorMap(snapshot.value.zones);
  const addressAliases = snapshot.value.aliases?.addresses ?? [];
  const addressById = new Map(addressAliases.map((a) => [a.id, a]));
  const { onItemsResolved, isDynamicId } = useDynamicAliasTracker(addressById);
  const baseAddresses = addressAliasesForFamily(addressAliases, draft.family);
  const staticAddresses = addressAliasesForFamily(addressAliases, draft.family, true);
  const fromHasDynamic = draft.from.some(isDynamicId);
  const toIsDynamic = draft.toKind === 'address' && Boolean(draft.toAddress) && isDynamicId(draft.toAddress);
  const zones = withMissingOptions(baseZones, draft.ingressZones);

  function submit(event: FormEvent) {
    event.preventDefault();
    void runSubmit(
      () => checkPortForward(draft),
      () => onSave(portForwardPayload(draft)),
      (err) => portForwardErrors(err, draft),
    );
  }

  return (
    <Drawer opened onClose={onClose} position="right" size="lg" title={entry ? t('nat.forward.editTitle', { name: entry.name }) : t('nat.forward.add')} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert ref={failureRef} tabIndex={-1} color="red" role="alert" title={t('nat.forward.notSaved')}>{failure}</Alert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput data-autofocus label={t('nat.column.name')} maxLength={128} required value={draft.name} error={errors.get('name')} onChange={(e) => patch({ name: e.currentTarget.value })} />
              <Textarea label={t('common.description')} maxLength={512} autosize minRows={2} value={draft.description} error={errors.get('description')} onChange={(e) => patch({ description: e.currentTarget.value })} />
              <Group justify="space-between" align="center" wrap="wrap">
                <Switch label={t('nat.column.enabled')} checked={draft.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
                <SegmentedControl
                  size="xs"
                  aria-label={t('nat.editor.family')}
                  value={draft.family}
                  onChange={(value) => {
                    const family = value as 'ipv4' | 'ipv6';
                    patch({
                      family,
                      ...(family === 'ipv6' && !draft.targetAddress.trim() ? { targetKind: 'self' } : {}),
                      ...(family === 'ipv6' ? { reflection: false } : {}),
                    });
                  }}
                  data={[
                    { value: 'ipv4', label: t('common.family.ipv4') },
                    { value: 'ipv6', label: t('common.family.ipv6') },
                  ]}
                />
              </Group>
              {draft.family === 'ipv6' && (
                <Text size="xs" c="dimmed">{t('nat.forward.ipv6Note')}</Text>
              )}

              <Fieldset legend={t('nat.column.match')}>
                <Stack gap="xs">
                  <MultiSelect
                    label={t('nat.forward.ingressZones')}
                    placeholder={t('nat.forward.chooseZones')}
                    required
                    searchable
                    data={zones}
                    value={draft.ingressZones}
                    error={errors.get('ingressZones')}
                    renderOption={({ option }) => (option.label === t('nat.editor.missing', { id: option.value }) ? <Text size="sm" className="error-text">{option.label}</Text> : <ZonePill name={option.label} color={zoneColors.get(option.value)} />)}
                    renderPill={(input) => <ZoneSelectionPill {...input} colors={zoneColors} />}
                    onChange={(ingressZones) => patch({ ingressZones })}
                  />
                  <Group align="flex-start" gap="xs" wrap="wrap">
                    <Stack gap={4}>
                      <Text size="sm" fw={500}>{t('nat.forward.protocol')}</Text>
                      <SegmentedControl
                        size="xs"
                        aria-label={t('nat.forward.protocol')}
                        value={draft.protocol}
                        onChange={(value) => patch({ protocol: value as PortForward['protocol'] })}
                        data={[
                          { value: 'tcp', label: t('common.protocol.tcp') },
                          { value: 'udp', label: t('common.protocol.udp') },
                          { value: 'tcp-udp', label: t('common.protocol.tcpUdp') },
                        ]}
                      />
                    </Stack>
                    <TextInput
                      className="grow"
                      classNames={mono}
                      label={t('nat.forward.ports')}
                      placeholder={t('nat.forward.ports.placeholder')}
                      maxLength={11}
                      required
                      value={draft.ports}
                      error={errors.get('ports')}
                      onChange={(e) => patch({ ports: e.currentTarget.value })}
                    />
                  </Group>
                  <AliasMultiSelect
                    api={api}
                    aliasType="addresses"
                    family={draft.family}
                    excludeDynamic={draft.fromNegated}
                    label={t('nat.forward.sources')}
                    placeholder={t('nat.forward.sources.placeholder')}
                    initialOptions={draft.fromNegated ? withSelectedLabels(staticAddresses, draft.from, addressById) : baseAddresses}
                    value={draft.from}
                    error={errors.get('from')}
                    onItemsResolved={onItemsResolved}
                    onSessionLost={onSessionLost}
                    onChange={(from) => patch({ from, ...(from.length === 0 ? { fromNegated: false } : {}) })}
                  />
                  {draft.from.length > 0 && (
                    <Switch
                      size="xs"
                      label={t('nat.forward.invertSource')}
                      description={fromHasDynamic ? t('nat.editor.cannotInvert') : undefined}
                      checked={draft.fromNegated}
                      disabled={fromHasDynamic && !draft.fromNegated}
                      onChange={(e) => patch({ fromNegated: e.currentTarget.checked })}
                    />
                  )}
                  <Stack gap={4}>
                    <Text size="sm" fw={500}>{t('nat.forward.destination')}</Text>
                    <SegmentedControl
                      size="xs"
                      aria-label={t('nat.forward.destinationMode')}
                      value={draft.toKind}
                      onChange={(value) => {
                        const nextKind = value as 'self' | 'address';
                        patch({
                          toKind: nextKind,
                          ...(nextKind === 'address' && draft.toNegated && draft.toAddress && isDynamicId(draft.toAddress)
                            ? { toAddress: '' }
                            : {}),
                        });
                      }}
                      data={[
                        { value: 'self', label: t('common.thisFirewall') },
                        { value: 'address', label: t('nat.forward.addressOrAlias') },
                      ]}
                    />
                  </Stack>
                  {draft.toKind === 'address' && (
                    <AliasSelect
                      api={api}
                      aliasType="addresses"
                      family={draft.family}
                      excludeDynamic={draft.toNegated}
                      label={t('nat.forward.destinationAlias')}
                      placeholder={t('nat.forward.destinationAlias.placeholder')}
                      initialOptions={draft.toNegated ? withSelectedLabels(staticAddresses, draft.toAddress ? [draft.toAddress] : [], addressById) : baseAddresses}
                      value={draft.toAddress || null}
                      error={errors.get('to')}
                      onItemsResolved={onItemsResolved}
                      onSessionLost={onSessionLost}
                      onChange={(value) => patch({ toAddress: value ?? '' })}
                    />
                  )}
                  <Switch
                    size="xs"
                    label={t('nat.forward.invertDestination')}
                    description={toIsDynamic ? t('nat.editor.cannotInvert') : undefined}
                    checked={draft.toNegated}
                    disabled={toIsDynamic && !draft.toNegated}
                    onChange={(e) => {
                      const checked = e.currentTarget.checked;
                      patch({
                        toNegated: checked,
                        ...(checked ? { reflection: false } : {}),
                        ...(checked && draft.toKind === 'self' && draft.toAddress && isDynamicId(draft.toAddress) ? { toAddress: '' } : {}),
                      });
                    }}
                  />
                </Stack>
              </Fieldset>

              <Fieldset legend={t('nat.forward.translation')}>
                <Stack gap="xs">
                  <Switch
                    label={t('nat.forward.noRedirect.label')}
                    checked={draft.noRedirect}
                    onChange={(e) => patch({ noRedirect: e.currentTarget.checked })}
                  />
                  {!draft.noRedirect && (
                    <>
                      <Stack gap={4}>
                        <Text size="sm" fw={500}>{t('nat.forward.target')}</Text>
                        <SegmentedControl
                          size="xs"
                          aria-label={t('nat.forward.targetMode')}
                          value={draft.targetKind}
                          onChange={(value) => patch({ targetKind: value as 'address' | 'self' })}
                          data={[
                            { value: 'address', label: t('nat.forward.ipAddress') },
                            { value: 'self', label: t('common.thisFirewall') },
                          ]}
                        />
                      </Stack>
                      {draft.targetKind === 'address' && (
                        <TextInput
                          classNames={mono}
                          label={t(draft.family === 'ipv6' ? 'nat.forward.targetIpv6' : 'nat.forward.targetIpv4')}
                          placeholder={t(draft.family === 'ipv6' ? 'nat.forward.targetIpv6.placeholder' : 'nat.forward.targetIpv4.placeholder')}
                          required
                          value={draft.targetAddress}
                          error={errors.get('target')}
                          onChange={(e) => patch({ targetAddress: e.currentTarget.value })}
                        />
                      )}
                      {draft.targetKind === 'self' && errors.get('target') && (
                        <Text size="xs" className="error-text">{errors.get('target')}</Text>
                      )}
                      <TextInput
                        w="12rem"
                        classNames={mono}
                        label={t('nat.forward.targetPort')}
                        description={t('nat.forward.targetPort.description')}
                        placeholder="8443"
                        inputMode="numeric"
                        value={draft.targetPort}
                        error={errors.get('targetPort')}
                        onChange={(e) => patch({ targetPort: e.currentTarget.value })}
                      />
                      <Stack gap={4}>
                        <Text size="sm" fw={500}>{t('nat.forward.filterRule')}</Text>
                        <SegmentedControl
                          size="xs"
                          aria-label={t('nat.forward.filterRule')}
                          value={draft.filterRule}
                          onChange={(value) => patch({ filterRule: value as 'auto' | 'none' })}
                          data={[
                            { value: 'auto', label: t('nat.forward.filterRule.auto') },
                            { value: 'none', label: t('nat.forward.filterRule.none') },
                          ]}
                        />
                      </Stack>
                      {draft.family !== 'ipv6' && !draft.toNegated && (
                        <Switch
                          label={t('nat.forward.reflection')}
                          checked={draft.reflection}
                          onChange={(e) => patch({ reflection: e.currentTarget.checked })}
                        />
                      )}
                    </>
                  )}
                  <Switch label={t('nat.forward.log')} checked={draft.log} onChange={(e) => patch({ log: e.currentTarget.checked })} />
                </Stack>
              </Fieldset>
            </Stack>
          </Fieldset>

          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{entry ? t('common.save') : t('nat.forward.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}

interface OneToOneEditorProps {
  api: ApiClient;
  entry?: OneToOneNat;
  snapshot: Snapshot;
  onClose(): void;
  onSessionLost(): void;
  onAbandoned(message: string): void;
  onSave(value: Omit<OneToOneNat, 'id'>): Promise<void>;
}

export function OneToOneEditor({ api, entry, snapshot, onClose, onSessionLost, onAbandoned, onSave }: OneToOneEditorProps) {
  const wanZone = snapshot.value.zones.find((z) => z.name.toLowerCase() === 'wan')?.id ?? snapshot.value.zones[0]?.id;
  const [draft, setDraft] = useState<OneToOneDraft>(() => oneToOneDraftOf(entry, wanZone));
  const { errors, failure, busy, failureRef, formRef, runSubmit } = useDrawerForm({ noun: t('nat.oneToOne.noun'), onClose, onSessionLost, onAbandoned });

  const patch = (next: Partial<OneToOneDraft>) => setDraft((prev) => ({ ...prev, ...next }));
  const baseZones = snapshot.value.zones.map((z) => ({ value: z.id, label: z.name }));
  const zoneColors = zoneColorMap(snapshot.value.zones);
  const addressAliases = snapshot.value.aliases?.addresses ?? [];
  const addressById = new Map(addressAliases.map((a) => [a.id, a]));
  const { onItemsResolved, isDynamicId } = useDynamicAliasTracker(addressById);
  const baseAddresses = addressAliasesForFamily(addressAliases, 'ipv4');
  const staticAddresses = addressAliasesForFamily(addressAliases, 'ipv4', true);
  const destHasDynamic = draft.destination.some(isDynamicId);
  const zones = withMissingOptions(baseZones, draft.zone ? [draft.zone] : []);

  function submit(event: FormEvent) {
    event.preventDefault();
    void runSubmit(
      () => checkOneToOne(draft),
      () => onSave(oneToOnePayload(draft)),
      (err) => oneToOneErrors(err, draft),
    );
  }

  return (
    <Drawer opened onClose={onClose} position="right" size="lg" title={entry ? t('nat.oneToOne.editTitle', { name: entry.name }) : t('nat.oneToOne.addTitle')} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <Alert ref={failureRef} tabIndex={-1} color="red" role="alert" title={t('nat.oneToOne.notSaved')}>{failure}</Alert>}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
              <TextInput data-autofocus label={t('nat.column.name')} maxLength={128} required value={draft.name} error={errors.get('name')} onChange={(e) => patch({ name: e.currentTarget.value })} />
              <Textarea label={t('common.description')} maxLength={512} autosize minRows={2} value={draft.description} error={errors.get('description')} onChange={(e) => patch({ description: e.currentTarget.value })} />
              <Switch label={t('nat.column.enabled')} checked={draft.enabled} onChange={(e) => patch({ enabled: e.currentTarget.checked })} />
              <Select
                label={t('nat.column.zone')}
                placeholder={t('nat.oneToOne.chooseZone')}
                required
                searchable
                data={zones}
                value={draft.zone || null}
                error={errors.get('zone')}
                renderOption={({ option }) => (option.label === t('nat.editor.missing', { id: option.value }) ? <Text size="sm" className="error-text">{option.label}</Text> : <ZonePill name={option.label} color={zoneColors.get(option.value)} />)}
                onChange={(value) => patch({ zone: value ?? '' })}
              />
              <Switch
                label={t('nat.oneToOne.noBinat.label')}
                checked={draft.noBinat}
                onChange={(e) => patch({ noBinat: e.currentTarget.checked })}
              />
              <TextInput
                classNames={mono}
                label={t('nat.oneToOne.internal')}
                placeholder={t('nat.oneToOne.internal.placeholder')}
                maxLength={18}
                required
                value={draft.internal}
                error={errors.get('internal')}
                onChange={(e) => patch({ internal: e.currentTarget.value })}
              />
              {!draft.noBinat && (
                <>
                  <TextInput
                    classNames={mono}
                    label={t('nat.oneToOne.external')}
                    description={t('nat.oneToOne.external.description')}
                    placeholder={t('nat.oneToOne.external.placeholder')}
                    maxLength={18}
                    required
                    value={draft.external}
                    error={errors.get('external')}
                    onChange={(e) => patch({ external: e.currentTarget.value })}
                  />
                  <AliasMultiSelect
                    api={api}
                    aliasType="addresses"
                    family="ipv4"
                    excludeDynamic={draft.destinationNegated}
                    label={t('nat.oneToOne.destinations')}
                    placeholder={t('nat.oneToOne.destinations.placeholder')}
                    initialOptions={draft.destinationNegated ? withSelectedLabels(staticAddresses, draft.destination, addressById) : baseAddresses}
                    value={draft.destination}
                    error={errors.get('destination')}
                    onItemsResolved={onItemsResolved}
                    onSessionLost={onSessionLost}
                    onChange={(destination) => patch({ destination, ...(destination.length === 0 ? { destinationNegated: false } : {}) })}
                  />
                  {draft.destination.length > 0 && (
                    <Switch
                      size="xs"
                      label={t('nat.oneToOne.invertDestination')}
                      description={destHasDynamic ? t('nat.editor.cannotInvert') : undefined}
                      checked={draft.destinationNegated}
                      disabled={destHasDynamic && !draft.destinationNegated}
                      error={errors.get('destinationNegated')}
                      onChange={(e) => patch({ destinationNegated: e.currentTarget.checked })}
                    />
                  )}
                  <Switch
                    label={t('nat.oneToOne.reflection')}
                    checked={draft.reflection}
                    onChange={(e) => patch({ reflection: e.currentTarget.checked })}
                  />
                </>
              )}
            </Stack>
          </Fieldset>

          <Group justify="flex-end" gap="xs" className="drawer-actions">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{entry ? t('common.save') : t('nat.oneToOne.add')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}
