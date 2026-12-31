import { Alert, Button, Drawer, Fieldset, Group, MultiSelect, NativeSelect, Stack, TagsInput, Textarea, TextInput } from '@mantine/core';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { icmpTypes } from '../aliasLiteral';
import { ApiClient, ApiError, fieldErrors, saveFailure } from '../api';
import {
  defaultHostnamesRefreshSeconds,
  defaultUrlRefreshSeconds,
  isInsecureHttpUrl,
  normalizeAliasHostnames,
  validateAliasHostnames,
  validateAliasRefreshSeconds,
  validateAliasUrl,
} from '../dynamicAlias';
import { t } from '../i18n';
import { isDynamicAddressAlias, type AddressAlias, type AliasKinds, type PortAlias, type SavedObject, type Snapshot } from '../types';
import { AliasMultiSelect } from './AliasPicker';
import type { Row } from './AliasesScreen';
import { SaveAlert } from './SaveAlert';

interface AliasEditorProps {
  api: ApiClient;
  // A row to edit, or the kind of alias to add.
  editing: Row | keyof AliasKinds;
  rows: Row[];
  snapshot?: Snapshot;
  onClose(): void;
  onSessionLost(): void;
  // A save failed after the panel was closed.
  onAbandoned(message: string): void;
  // The panel refused a save from the aliases it was given: they may be stale, and are read again.
  onRefused(): void;
  onSave<K extends keyof AliasKinds>(kind: K, alias: Omit<AliasKinds[K], 'id'>, saved?: SavedObject<AliasKinds[K]>): Promise<void>;
}

const field = /^\/(name|description|kind|protocol|address|prefix|first|last|members|url|names|refreshSeconds|ports|types)(?:\/|$)/;

function forbiddenDynamicPlacement(id: string, rows: Row[], snapshot?: Snapshot): string | undefined {
  const holder = rows.find((row) => row.item.value.members?.includes(id));
  if (holder) return t('aliases.editor.placement.group', { group: holder.item.value.name });
  if (snapshot?.value.management?.allowedSources?.includes(id)) {
    return t('aliases.editor.placement.management');
  }
  const negatedRule = (snapshot?.value.rules ?? []).find(
    (rule) => (rule.from.not && rule.from.addresses.includes(id)) || (rule.to.not && rule.to.addresses.includes(id)),
  );
  if (negatedRule) {
    return t('aliases.editor.placement.rule', { rule: negatedRule.name });
  }
  const negatedForward = (snapshot?.value.nat?.portForwards ?? []).find(
    (fwd) => (fwd.fromNegated && fwd.from?.includes(id)) || (fwd.toNegated && fwd.to?.address === id),
  );
  if (negatedForward) {
    return t('aliases.editor.placement.portForward', { name: negatedForward.name });
  }
  const negatedOneToOne = (snapshot?.value.nat?.oneToOne ?? []).find(
    (entry) => entry.destinationNegated && entry.destination?.includes(id),
  );
  if (negatedOneToOne) {
    return t('aliases.editor.placement.oneToOne', { name: negatedOneToOne.name });
  }
  return undefined;
}

export function AliasEditor({ api, editing, rows, snapshot, onClose, onSessionLost, onAbandoned, onRefused, onSave }: AliasEditorProps) {
  const kind = typeof editing === 'string' ? editing : editing.kind;
  const saved = typeof editing === 'string' ? undefined : editing;
  const savedAddress = saved?.kind === 'addresses' ? saved.item : undefined;
  const savedPort = saved?.kind === 'ports' ? saved.item : undefined;
  const address = savedAddress?.value;
  const port = savedPort?.value;
  const noun = t(`aliases.noun.${kind}`);
  const title = saved ? t(`aliases.editor.editTitle.${kind}`, { name: saved.item.value.name }) : t(kind === 'addresses' ? 'aliases.addAddresses' : 'aliases.addPorts');
  const [name, setName] = useState(saved?.item.value.name ?? '');
  const [description, setDescription] = useState(saved?.item.value.description ?? '');
  const [what, setWhat] = useState<string>(address?.kind ?? port?.protocol ?? (kind === 'addresses' ? 'host' : 'tcp'));
  const [value, setValue] = useState(address?.address ?? address?.prefix ?? address?.first ?? '');
  const [last, setLast] = useState(address?.last ?? '');
  const [url, setUrl] = useState(address?.url ?? '');
  const [hostnames, setHostnames] = useState<string[]>(address?.names ?? []);
  const [refreshSeconds, setRefreshSeconds] = useState(
    address?.refreshSeconds !== undefined
      ? String(address.refreshSeconds)
      : String(address?.kind === 'hostnames' ? defaultHostnamesRefreshSeconds : defaultUrlRefreshSeconds),
  );
  const refreshTouchedRef = useRef(address?.refreshSeconds !== undefined);
  const [ports, setPorts] = useState((port?.ports ?? []).join(', '));
  const [types, setTypes] = useState(port?.types ?? []);
  const [members, setMembers] = useState(saved?.item.value.members ?? []);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [errorFocusTick, setErrorFocusTick] = useState(0);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  // A save may answer after this panel was closed and another opened: it then closes nothing.
  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  // A refusal shows above the form, which may be scrolled away from it: it comes into view once, when it arrives.
  const failureRef = useRef<HTMLDivElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  useEffect(() => {
    if (errorFocusTick === 0) return;
    const invalid = formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)');
    invalid?.scrollIntoView?.({ block: 'nearest' });
    invalid?.focus?.();
  }, [errorFocusTick]);

  // A group holds aliases of its own kind that are not groups (and for addresses, not dynamic url/hostnames), and never itself.
  const candidates = rows
    .filter((row) => (
      row.kind === kind
      && row.item.value.id !== saved?.item.value.id
      && (row.kind === 'addresses'
        ? row.item.value.kind !== 'group' && !isDynamicAddressAlias(row.item.value)
        : row.item.value.protocol !== 'group')
    ))
    .map((row) => ({ value: row.item.value.id, label: row.item.value.name }));

  function clearError(key: string) {
    setErrors((cur) => {
      if (!cur.has(key)) return cur;
      const next = new Map(cur);
      next.delete(key);
      return next;
    });
  }

  // Another kind shows other fields: what was said of the old ones goes with them, and the rest stays.
  function change(next: string) {
    if (kind === 'addresses' && !refreshTouchedRef.current) {
      if (next === 'hostnames') setRefreshSeconds(String(defaultHostnamesRefreshSeconds));
      else if (next === 'url') setRefreshSeconds(String(defaultUrlRefreshSeconds));
    }
    setWhat(next);
    setErrors((cur) => new Map([...cur].filter(([k]) => k === 'name' || k === 'description')));
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setFailure('');
    if (!name.trim()) {
      setErrors(new Map([['name', t('aliases.editor.nameRequired')]]));
      setErrorFocusTick((n) => n + 1);
      return;
    }
    // The engine refuses a name another alias of the kind has, and may blame the other one by its ID.
    if (rows.some((row) => row.kind === kind && row.item.value.id !== saved?.item.value.id && row.item.value.name === name.trim())) {
      setErrors(new Map([['name', t(`aliases.editor.nameTaken.${kind}`)]]));
      setErrorFocusTick((n) => n + 1);
      onRefused();
      return;
    }
    if (saved && what === 'group') {
      const holder = rows.find((row) => row.item.value.members?.includes(saved.item.value.id));
      if (holder) {
        setErrors(new Map([[kind === 'addresses' ? 'kind' : 'protocol', t('aliases.editor.groupInGroup', { group: holder.item.value.name })]]));
        setErrorFocusTick((n) => n + 1);
        onRefused();
        return;
      }
    }
    if (saved && kind === 'addresses' && (what === 'url' || what === 'hostnames')) {
      const placementError = forbiddenDynamicPlacement(saved.item.value.id, rows, snapshot);
      if (placementError) {
        setErrors(new Map([['kind', placementError]]));
        setErrorFocusTick((n) => n + 1);
        onRefused();
        return;
      }
    }
    if (kind === 'addresses' && (what === 'url' || what === 'hostnames')) {
      const localErrors = new Map<string, string>();
      if (what === 'url') {
        const urlErr = validateAliasUrl(url);
        if (urlErr) localErrors.set('url', urlErr);
      } else {
        const namesErr = validateAliasHostnames(hostnames);
        if (namesErr) localErrors.set('names', namesErr);
      }
      const refreshErr = validateAliasRefreshSeconds(refreshSeconds);
      if (refreshErr) localErrors.set('refreshSeconds', refreshErr);
      if (localErrors.size > 0) {
        setErrors(localErrors);
        setErrorFocusTick((n) => n + 1);
        return;
      }
    }
    setBusy(true);
    setErrors(new Map());
    const identity = { name: name.trim(), ...(description ? { description } : {}) };
    try {
      if (kind === 'addresses') {
        const body: Omit<AddressAlias, 'id'> = {
          ...identity,
          kind: what as AddressAlias['kind'],
          ...(what === 'host'
            ? { address: value.trim() }
            : what === 'network'
              ? { prefix: value.trim() }
              : what === 'range'
                ? { first: value.trim(), last: last.trim() }
                : what === 'url'
                  ? { url: url.trim(), refreshSeconds: Number(refreshSeconds.trim()) }
                  : what === 'hostnames'
                    ? { names: normalizeAliasHostnames(hostnames), refreshSeconds: Number(refreshSeconds.trim()) }
                    : { members }),
        };
        await onSave('addresses', body, savedAddress);
      } else {
        const body: Omit<PortAlias, 'id'> = { ...identity, protocol: what as PortAlias['protocol'],
          ...(what === 'group' ? { members } : what === 'tcp' || what === 'udp' ? { ports: ports.replace(/\s*-\s*/g, '-').split(/[\s,]+/).filter(Boolean) } : types.length > 0 ? { types } : {}) };
        await onSave('ports', body, savedPort);
      }
      if (open.current) onClose();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      // The panel was closed while the save was out: the page says what became of it.
      if (!open.current) return onAbandoned(saveFailure(error, new Map(), noun));
      const fields = fieldErrors(error, field);
      setErrors(fields);
      if (fields.size > 0 && !fields.has('')) setErrorFocusTick((n) => n + 1);
      setFailure(saveFailure(error, fields, noun));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={title} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} title={t('aliases.editor.notSaved')}>{failure}</SaveAlert>}
          {/* What is sent is what the form held when Save was pressed: nothing is typed over it meanwhile. */}
          <Fieldset variant="unstyled" disabled={busy}>
            <Stack>
          <TextInput data-autofocus label={t('aliases.column.name')} maxLength={128} required value={name} error={errors.get('name')} onChange={(event) => { setName(event.currentTarget.value); clearError('name'); }} />
          <Textarea autosize label={t('common.description')} maxLength={4096} minRows={1} maxRows={4} value={description} error={errors.get('description')} onChange={(event) => { setDescription(event.currentTarget.value); clearError('description'); }} />
          {kind === 'addresses' ? (
            <>
              <NativeSelect label={t('aliases.column.kind')} value={what} error={errors.get('kind')} onChange={(event) => change(event.currentTarget.value)}
                data={[
                  { value: 'host', label: t('aliases.editor.kind.host') },
                  { value: 'network', label: t('aliases.editor.kind.network') },
                  { value: 'range', label: t('aliases.editor.kind.range') },
                  { value: 'group', label: t('aliases.editor.kind.group') },
                  { value: 'url', label: t('aliases.editor.kind.url') },
                  { value: 'hostnames', label: t('aliases.editor.kind.hostnames') },
                ]} />
              {what === 'host' && <TextInput label={t('aliases.editor.address')} description={t('aliases.editor.address.description')} placeholder="192.168.1.10" value={value} error={errors.get('address')} onChange={(event) => setValue(event.currentTarget.value)} />}
              {what === 'network' && <TextInput label={t('aliases.editor.network')} description={t('aliases.editor.network.description')} placeholder="192.168.1.0/24" value={value} error={errors.get('prefix')} onChange={(event) => setValue(event.currentTarget.value)} />}
              {what === 'range' && (
                <>
                  <TextInput label={t('aliases.editor.first')} placeholder="192.168.1.100" value={value} error={errors.get('first')} onChange={(event) => setValue(event.currentTarget.value)} />
                  <TextInput label={t('aliases.editor.last')} description={t('aliases.editor.last.description')} placeholder="192.168.1.199" value={last} error={errors.get('last')} onChange={(event) => setLast(event.currentTarget.value)} />
                </>
              )}
              {what === 'url' && (
                <>
                  <TextInput
                    label={t('aliases.editor.url')}
                    description={t('aliases.editor.url.description')}
                    placeholder={t('aliases.editor.url.placeholder')}
                    required
                    value={url}
                    error={errors.get('url')}
                    onChange={(event) => { setUrl(event.currentTarget.value); clearError('url'); }}
                  />
                  {isInsecureHttpUrl(url) && (
                    <Alert color="yellow" role="status" title={t('aliases.editor.insecure.title')}>
                      {t('aliases.editor.insecure.text')}
                    </Alert>
                  )}
                </>
              )}
              {what === 'hostnames' && (
                <TagsInput
                  label={t('aliases.editor.hostnames')}
                  description={t('aliases.editor.hostnames.description')}
                  placeholder={t('aliases.editor.hostnames.placeholder')}
                  splitChars={[',', ' ', '\t', '\n', '\r']}
                  required
                  clearable
                  value={hostnames}
                  error={errors.get('names')}
                  onChange={(next) => { setHostnames(normalizeAliasHostnames(next)); clearError('names'); }}
                />
              )}
              {(what === 'url' || what === 'hostnames') && (
                <TextInput
                  label={t('aliases.editor.refresh')}
                  description={t('aliases.editor.refresh.description')}
                  placeholder={what === 'hostnames' ? String(defaultHostnamesRefreshSeconds) : String(defaultUrlRefreshSeconds)}
                  inputMode="numeric"
                  required
                  value={refreshSeconds}
                  error={errors.get('refreshSeconds')}
                  onChange={(event) => {
                    refreshTouchedRef.current = true;
                    setRefreshSeconds(event.currentTarget.value);
                    clearError('refreshSeconds');
                  }}
                />
              )}
            </>
          ) : (
            <>
              <NativeSelect label={t('aliases.editor.protocol')} value={what} error={errors.get('protocol')} onChange={(event) => { change(event.currentTarget.value); setTypes([]); }}
                data={[{ value: 'tcp', label: t('common.protocol.tcp') }, { value: 'udp', label: t('common.protocol.udp') }, { value: 'icmp', label: t('common.protocol.icmp') }, { value: 'icmpv6', label: t('common.protocol.icmpv6') }, { value: 'group', label: t('aliases.editor.portGroup') }]} />
              {(what === 'tcp' || what === 'udp') && <TextInput label={t('aliases.editor.ports')} description={t('aliases.editor.ports.description')} value={ports} error={errors.get('ports')} onChange={(event) => setPorts(event.currentTarget.value)} />}
              {(what === 'icmp' || what === 'icmpv6') && <MultiSelect label={t('aliases.editor.types')} description={t('aliases.editor.types.description')} data={icmpTypes[what]} value={types} error={errors.get('types')} clearable onChange={setTypes} />}
            </>
          )}
          {what === 'group' && (
            <AliasMultiSelect
              api={api}
              aliasType={kind}
              excludeGroups
              excludeDynamic={kind === 'addresses'}
              exclude={saved?.item.value.id}
              label={t('aliases.editor.members')}
              description={t(`aliases.editor.members.${kind}`)}
              placeholder={t(`aliases.editor.members.placeholder.${kind}`)}
              initialOptions={candidates}
              value={members}
              error={errors.get('members')}
              clearable
              onSessionLost={onSessionLost}
              onChange={setMembers}
            />
          )}
            </Stack>
          </Fieldset>
          <Group justify="flex-end" className="drawer-actions">
            <Button variant="default" onClick={onClose}>{t('common.cancel')}</Button>
            <Button loading={busy} type="submit">{t('aliases.editor.save')}</Button>
          </Group>
        </Stack>
      </form>
    </Drawer>
  );
}
