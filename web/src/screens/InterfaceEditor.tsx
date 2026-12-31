import { Alert, Anchor, Badge, Button, Checkbox, Drawer, Fieldset, Group, List, MultiSelect, NativeSelect, PasswordInput, Select, SimpleGrid, Stack, Switch, Text, TextInput } from '@mantine/core';
import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { ApiError, saveFailure, type ApiClient } from '../api';
import { t } from '../i18n';
import { bondModes, draftOf, foldHiddenRaErrors, hashPolicyModes, interfaceErrors, interfaceOperations, ipv4Modes, ipv6Modes, lacpRates, lldpEmitModes, lldpReceiveModes, memberLinkOptions, modeLabel, newZoneOption, offloadOptions, raModeDescription, raModes, raPriorities, removeOperations, serversLeftBehind, supportsRouterAdvertisements, transmitHashPolicies, validatePppoePassword, validatePppoeUsername, validatePref64, validateRaDnsServers, vlanParentOptions, words, type InterfaceDraft } from '../interfaceEdit';
import type { BondMode, ConfigBatchOperation, LacpRate, LinkStatus, LldpEmitMode, LldpReceiveMode, OffloadKey, RaMode, RaPriority, SavedLink, SavedObject, Segment, Snapshot, TransmitHashPolicy, VirtualLinkKind } from '../types';
import { useResource } from '../useResource';
import { SaveAlert } from './SaveAlert';
import { ZonePill } from './ZoneBadge';

interface InterfaceEditorProps {
  // Reads the device's live offloads; without it the panel shows the saved settings only.
  api?: ApiClient;
  link?: SavedObject<SavedLink>;
  segment?: SavedObject<Segment>;
  // The segments not bound on this node, which the interface may take when it has none.
  unbound?: Array<SavedObject<Segment>>;
  live?: LinkStatus;
  newKind?: VirtualLinkKind;
  snapshot: Snapshot;
  onClose(): void;
  onSessionLost(): void;
  // A save failed after the panel was closed.
  onAbandoned(message: string): void;
  onSave(operations: ConfigBatchOperation[]): Promise<void>;
}

const offloadOn = { value: 'on', label: t('interfaces.editor.offloads.on') };
const offloadOff = { value: 'off', label: t('interfaces.editor.offloads.off') };
const offloadModesUnknown = [{ value: 'default', label: t('interfaces.editor.offloads.default') }, offloadOn, offloadOff];
const offloadModesOn = [{ value: 'default', label: t('interfaces.editor.offloads.defaultOn') }, offloadOn, offloadOff];
const offloadModesOff = [{ value: 'default', label: t('interfaces.editor.offloads.defaultOff') }, offloadOn, offloadOff];

function offloadModeOptions(cardDefault?: boolean) {
  if (cardDefault === true) return offloadModesOn;
  if (cardDefault === false) return offloadModesOff;
  return offloadModesUnknown;
}

// Each managed offload: what the device runs now, and whether the saved link turns it on, off or leaves the default.
function OffloadSettings({ api, mac, value, error, onSessionLost, onChange }: {
  api?: ApiClient;
  mac?: string;
  value: Partial<Record<OffloadKey, boolean>>;
  error?: string;
  onSessionLost(): void;
  onChange(next: Partial<Record<OffloadKey, boolean>>): void;
}) {
  const idPrefix = useId();
  // null: the device is not on the box; undefined: nothing to ask.
  const load = useCallback(async () => (api && mac ? (await api.deviceOffloads()).items.find((d) => d.permanentAddress.toLowerCase() === mac.toLowerCase()) ?? null : undefined), [api, mac]);
  const live = useResource(load, onSessionLost);
  const choose = (key: OffloadKey, mode: string) => {
    const next = { ...value };
    if (mode === 'default') delete next[key];
    else next[key] = mode === 'on';
    onChange(next);
  };
  const showLive = Boolean(api && mac) && live.data !== null && !live.error;
  return (
    <Fieldset legend={t('interfaces.editor.offloads.legend')}>
      <Stack gap="xs">
        <Text size="sm" c="dimmed">{t('interfaces.editor.offloads.description')}</Text>
        {live.error && <Text size="sm" className="error-text" role="alert">{t('interfaces.editor.offloads.unavailable', { error: live.error })}</Text>}
        {live.data === null && <Text size="sm" c="dimmed">{t('interfaces.editor.offloads.absent')}</Text>}
        {error && <Text size="sm" className="error-text" role="alert">{error}</Text>}
        <div className={showLive ? 'offload-list--live' : undefined}>
          <div className="offload-header" aria-hidden="true">
            <span>{t('interfaces.editor.offloads.offload')}</span>
            {showLive && <span>{t('interfaces.editor.offloads.current')}</span>}
            <span>{t('interfaces.editor.offloads.setting')}</span>
          </div>
          {offloadOptions.map(({ key, label }) => {
            const state = live.data?.offloads[key];
            const saved = value[key];
            const id = `${idPrefix}-${key}`;
            const liveId = showLive ? `${id}-live` : undefined;
            const noteId = state?.fixed ? `${id}-note` : undefined;
            const describedBy = [liveId, noteId].filter(Boolean).join(' ') || undefined;
            return (
              <div key={key} className="offload-row">
                <div className="offload-name">
                  <label htmlFor={id} className="offload-label">{label}</label>
                  {state?.fixed && <Text id={noteId} size="xs" c="dimmed">{t('interfaces.editor.offloads.fixed')}</Text>}
                </div>
                {showLive && (
                  <div id={liveId} className="offload-live">
                    <span className="offload-live-label">{t('interfaces.editor.offloads.currentLabel')} </span>
                    {state ? (
                      <Badge variant="dot" color={state.active ? 'green' : 'gray'} className="plain-badge">
                        {state.active ? t('interfaces.editor.offloads.on') : t('interfaces.editor.offloads.off')}
                      </Badge>
                    ) : live.data ? (
                      <Text size="xs" c="dimmed">{t('interfaces.editor.offloads.notReported')}</Text>
                    ) : (
                      <Text size="xs" c="dimmed">{t('interfaces.editor.offloads.reading')}</Text>
                    )}
                  </div>
                )}
                <NativeSelect
                  id={id}
                  attributes={describedBy ? { input: { 'aria-describedby': describedBy } } : undefined}
                  className="offload-select"
                  data={offloadModeOptions(state?.default)}
                  value={saved === undefined ? 'default' : saved ? 'on' : 'off'}
                  disabled={Boolean(state?.fixed) && saved === undefined}
                  onChange={(event) => choose(key, event.currentTarget.value)}
                />
              </div>
            );
          })}
        </div>
      </Stack>
    </Fieldset>
  );
}

// Addresses, gateways and IDs read in a fixed-width face, as they do in the table, so 0 and O, 1 and l differ.
const mono = { input: 'mono-input' };
// A link kind, shown as the configuration names it.
const ethernetKind = 'ethernet';
// Names and example values, the same in every language.
const mtuLabel = 'MTU';
const lldpLabel = 'LLDP';
const examples = { ipv6Address: '2001:db8::1/64', ipv6Gateway: '2001:db8::ffff', ulaAddress: 'fd00:1::1/64', pref64: '64:ff9b::/96', raSearchDomains: 'home.arpa, lab.example', searchDomains: 'lan.example' };
const placeholderOption = { value: '', label: t('interfaces.editor.choose'), disabled: true };
const newKindTitle: Record<VirtualLinkKind, string> = { vlan: t('interfaces.editor.title.addVlan'), bridge: t('interfaces.editor.title.addBridge'), bond: t('interfaces.editor.title.addBond'), pppoe: t('interfaces.editor.title.addPppoe') };

// Walk member links to the top-level master (e.g. ethernet -> bond -> bridge), guarded against cycles.
function topMasterOf(links: SavedLink[], id: string): SavedLink | undefined {
  let currentId = id;
  let master: SavedLink | undefined;
  const visited = new Set<string>([id]);
  while (true) {
    const next = links.find((item) => item.members?.includes(currentId));
    if (!next || visited.has(next.id)) return master;
    visited.add(next.id);
    master = next;
    currentId = next.id;
  }
}

// What keeps an interface from being removed, as far as the saved configuration says; the engine has the last word.
function removalBlockers(snapshot: Snapshot, link: SavedLink, segment: Segment | undefined) {
  const blockers: string[] = [];
  if (segment && snapshot.value.management?.segment === segment.id) blockers.push(t('interfaces.editor.blocker.managed'));
  for (const other of snapshot.value.segments) {
    const from = (other.addressing.ipv6 as { from?: string }).from;
    if (segment && other.id !== segment.id && from === segment.id) blockers.push(t('interfaces.editor.blocker.delegates', { name: other.name }));
  }
  for (const other of snapshot.value.links) {
    if (other.parent === link.id) blockers.push(other.kind === 'pppoe' ? t('interfaces.editor.blocker.pppoe', { name: other.name }) : t('interfaces.editor.blocker.vlan', { name: other.name }));
    if (other.members?.includes(link.id)) blockers.push(t('interfaces.editor.blocker.member', { name: other.name }));
  }
  return blockers;
}

// The panel edits an interface as the configuration holds it: the link, and the segment that puts a network on it.
// What it does not show (DHCPv6 client options) is kept as saved.
export function InterfaceEditor({ api, link, segment, unbound = [], live, newKind, snapshot, onClose, onSessionLost, onAbandoned, onSave }: InterfaceEditorProps) {
  const [draft, setDraft] = useState<InterfaceDraft>(() => draftOf(link?.value, segment?.value, live, newKind));
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState(false);
  const mtuEdited = useRef(false);
  // A save may answer after this panel was closed and another opened: it then closes nothing.
  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  const failureRef = useRef<HTMLDivElement>(null);
  // Remove… leaves the bar when a removal is blocked: the focus goes to Cancel, not to the page.
  const cancelRef = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (failure) failureRef.current?.scrollIntoView?.({ block: 'nearest' }); }, [failure]);
  // A refused field may be scrolled out of view: the first one comes into view and takes the focus.
  const formRef = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (errors.size === 0) return;
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.scrollIntoView?.({ block: 'center' });
    formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]:not(:disabled)')?.focus();
  }, [errors]);

  const set = (next: Partial<InterfaceDraft>) => setDraft((current) => ({ ...current, ...next }));
  const managed = segment !== undefined && snapshot.value.management?.segment === segment.value.id;
  const master = link ? topMasterOf(snapshot.value.links, link.value.id) : undefined;
  // A management zone holds no segment: it is not offered, unless the saved segment is in it, which the engine refuses.
  const managementZones = snapshot.value.management?.zones ?? [];
  const zones = [...snapshot.value.zones.filter((zone) => !managementZones.includes(zone.id) || zone.id === segment?.value.zone).map((zone) => ({ value: zone.id, label: zone.name })), { value: newZoneOption, label: t('interfaces.editor.newZoneOption') }];
  // A delegated prefix comes from another segment's DHCPv6 client.
  const delegators = snapshot.value.segments.filter((item) => item.id !== segment?.value.id && item.addressing.ipv6.mode === 'dhcp6').map((item) => ({ value: item.id, label: item.name }));
  // A saved source that no longer delegates stays shown, disabled, so the field says what is wrong with it.
  const fromUnmatched = Boolean(draft.ipv6From) && !delegators.some((item) => item.value === draft.ipv6From);
  const unmatchedFrom = snapshot.value.segments.find((item) => item.id === draft.ipv6From);
  const prefixSources = fromUnmatched
    ? [{ value: draft.ipv6From, label: unmatchedFrom ? t('interfaces.editor.prefixFrom.unsupported', { segment: unmatchedFrom.name }) : t('interfaces.editor.prefixFrom.missing', { id: draft.ipv6From }), disabled: true }, ...delegators]
    : delegators;
  // PPPoE segments negotiate IPv4 via PPP (or none) and IPv6 via SLAAC, DHCPv6, or none. Management has a static IPv4
  // address and never reaches out: its IPv6, if any, is static or from a delegated prefix.
  const allowedModes4 = managed
    ? ipv4Modes.filter((mode) => mode.value === 'static')
    : draft.kind === 'pppoe'
      ? ipv4Modes.filter((mode) => mode.value === 'ppp' || mode.value === 'none')
      : ipv4Modes.filter((mode) => mode.value !== 'ppp');
  const modes4 = draft.ipv4Mode && !allowedModes4.some((mode) => mode.value === draft.ipv4Mode)
    ? [{ value: draft.ipv4Mode, label: t('interfaces.editor.mode.unsupported', { mode: modeLabel(ipv4Modes, draft.ipv4Mode) }), disabled: true }, ...allowedModes4]
    : allowedModes4;
  const allowedModes6 = managed
    ? ipv6Modes.filter((mode) => mode.value === 'none' || mode.value === 'static' || mode.value === 'delegated')
    : draft.kind === 'pppoe'
    ? ipv6Modes.filter((mode) => mode.value === 'none' || mode.value === 'slaac' || mode.value === 'dhcp6')
    : ipv6Modes;
  const modes6 = draft.ipv6Mode && !allowedModes6.some((mode) => mode.value === draft.ipv6Mode)
    ? [{ value: draft.ipv6Mode, label: managed ? t('interfaces.editor.mode.unsupported', { mode: modeLabel(ipv6Modes, draft.ipv6Mode) }) : t('interfaces.editor.mode.unsupportedPppoe', { mode: modeLabel(ipv6Modes, draft.ipv6Mode) }), disabled: true }, ...allowedModes6]
    : allowedModes6;
  const parentOptions = draft.kind === 'vlan' || draft.kind === 'pppoe' ? vlanParentOptions(snapshot, link?.value.id, draft.parent) : [];
  const memberOptions = draft.kind === 'bridge' || draft.kind === 'bond' ? memberLinkOptions(snapshot, draft.kind, link?.value.id, draft.members) : [];
  const pppoeParentHasDhcp4 = draft.kind === 'pppoe' && Boolean(draft.parent)
    && snapshot.value.segments.some((item) => item.link === draft.parent && item.addressing.ipv4.mode === 'dhcp');
  const pppoePasswordUnresolved = draft.kind === 'pppoe' && Boolean(link?.value.password?.unresolved);
  const pppoePasswordRequired = draft.kind === 'pppoe' && (!link || (pppoePasswordUnresolved && draft.enabled));
  const blockers = link ? removalBlockers(snapshot, link.value, segment?.value) : [];
  const dropsSegment = Boolean(segment) && !draft.assigned;

  // Checks the engine would make too, said before anything is sent.
  function check(): Map<string, string> {
    const found = new Map<string, string>();
    if (!draft.name.trim()) found.set('name', t('interfaces.editor.error.name'));
    const rawMtu = draft.mtu.trim();
    const mtu = Number(rawMtu);
    if (!/^\d+$/.test(rawMtu) || mtu < 68 || mtu > 65535) found.set('mtu', t('interfaces.editor.error.mtu'));
    const checkOptionalInt = (raw: string, min: number, max: number, field: string, message: string) => {
      const trimmed = raw.trim();
      if (!trimmed) return;
      const value = Number(trimmed);
      if (!/^\d+$/.test(trimmed) || value < min || value > max) found.set(field, message);
    };
    if (draft.kind === 'vlan') {
      const parent = snapshot.value.links.find((item) => item.id === draft.parent);
      if (!draft.parent) found.set('parent', t('interfaces.editor.error.parent'));
      else if (parent && !found.has('mtu') && mtu > parent.mtu) found.set('mtu', t('interfaces.editor.error.mtuParent', { mtu: parent.mtu }));
      const rawVlan = draft.vlanId.trim();
      const vlanId = Number(rawVlan);
      if (!/^\d+$/.test(rawVlan) || vlanId < 1 || vlanId > 4094) found.set('vlanId', t('interfaces.editor.error.vlanId'));
      else if (draft.parent) {
        const duplicate = snapshot.value.links.find((item) => item.kind === 'vlan' && item.id !== link?.value.id && item.parent === draft.parent && item.vlanId === vlanId);
        if (duplicate) found.set('vlanId', t('interfaces.editor.error.vlanDuplicate', { id: vlanId, name: duplicate.name }));
      }
    } else if (draft.kind === 'pppoe') {
      const parent = snapshot.value.links.find((item) => item.id === draft.parent);
      if (!draft.parent) found.set('parent', t('interfaces.editor.error.parent'));
      else if (parent && !found.has('mtu') && mtu > parent.mtu - 8) found.set('mtu', t('interfaces.editor.error.mtuPppoe', { mtu: parent.mtu - 8 }));
      const usernameErr = validatePppoeUsername(draft.pppoeUsername);
      if (usernameErr) found.set('pppoeUsername', usernameErr);
      const passwordErr = validatePppoePassword(draft.pppoePassword, pppoePasswordRequired);
      if (passwordErr) found.set('pppoePassword', passwordErr);
    } else if (draft.kind === 'bridge' && draft.stp) {
      checkOptionalInt(draft.stpPriority, 0, 65535, 'stpPriority', t('interfaces.editor.error.stpPriority'));
      checkOptionalInt(draft.forwardDelay, 2, 30, 'forwardDelay', t('interfaces.editor.error.forwardDelay'));
      checkOptionalInt(draft.helloTime, 1, 10, 'helloTime', t('interfaces.editor.error.helloTime'));
      checkOptionalInt(draft.maxAge, 6, 40, 'maxAge', t('interfaces.editor.error.maxAge'));
      if (!found.has('forwardDelay') && !found.has('helloTime') && !found.has('maxAge') && (draft.forwardDelay.trim() || draft.helloTime.trim() || draft.maxAge.trim())) {
        const hello = draft.helloTime.trim() ? Number(draft.helloTime.trim()) : 2;
        const fwd = draft.forwardDelay.trim() ? Number(draft.forwardDelay.trim()) : 15;
        const maxAge = draft.maxAge.trim() ? Number(draft.maxAge.trim()) : 20;
        if (maxAge < 2 * (hello + 1)) found.set('maxAge', t('interfaces.editor.error.maxAgeHello'));
        if (2 * (fwd - 1) < maxAge) found.set('forwardDelay', t('interfaces.editor.error.forwardDelayMaxAge'));
      }
    } else if (draft.kind === 'bond') {
      if (!draft.bondMode) found.set('bondMode', t('interfaces.editor.error.bondMode'));
      if (draft.members.length === 0) found.set('members', t('interfaces.editor.error.bondMembers'));
      checkOptionalInt(draft.miiMonitorMs, 0, 60000, 'miiMonitorMs', t('interfaces.editor.error.miiMonitorMs'));
    }
    if (!draft.assigned) return found;
    if (!draft.segmentName.trim()) found.set('segmentName', t('interfaces.editor.error.segmentName'));
    if (!draft.zone) found.set('zone', t('interfaces.editor.error.zone'));
    if (draft.zone === newZoneOption && !draft.newZone.trim()) found.set('newZone', t('interfaces.editor.error.newZone'));
    if (!draft.ipv4Mode) found.set('ipv4', t('interfaces.editor.error.ipv4'));
    else if (!allowedModes4.some((mode) => mode.value === draft.ipv4Mode)) found.set('ipv4', managed ? t('interfaces.editor.error.ipv4Management') : draft.kind === 'pppoe' ? t('interfaces.editor.error.ipv4Pppoe') : t('interfaces.editor.error.pppOnly'));
    else if (draft.ipv4Mode === 'static' && !draft.ipv4Addresses.trim()) found.set('ipv4Addresses', t('interfaces.editor.error.ipv4Addresses'));
    if (managed && draft.ipv4Mode === 'static' && draft.ipv4Gateway.trim()) found.set('ipv4Gateway', t('interfaces.editor.error.ipv4GatewayManagement'));
    if (!draft.ipv6Mode) found.set('ipv6', t('interfaces.editor.error.ipv6'));
    else if (!allowedModes6.some((mode) => mode.value === draft.ipv6Mode)) found.set('ipv6', managed ? t('interfaces.editor.error.ipv6Management') : t('interfaces.editor.error.ipv6Pppoe'));
    else if (draft.ipv6Mode === 'static' && !draft.ipv6Addresses.trim()) found.set('ipv6Addresses', t('interfaces.editor.error.ipv6Addresses'));
    else if (draft.ipv6Mode === 'dhcp6' && draft.ipv6PrefixLength.trim() && !/^([1-9]|[1-5][0-9]|6[0-4])$/.test(draft.ipv6PrefixLength.trim())) found.set('ipv6PrefixLength', t('interfaces.editor.error.ipv6PrefixLength'));
    else if (draft.ipv6Mode === 'delegated') {
      if (!delegators.some((item) => item.value === draft.ipv6From)) found.set('ipv6From', delegators.length === 0 ? t('interfaces.editor.prefixFrom.none') : t('interfaces.editor.error.ipv6From'));
      if (!draft.ipv6SubnetId.trim()) found.set('ipv6SubnetId', t('interfaces.editor.error.ipv6SubnetId'));
    }
    if (managed && draft.ipv6Mode === 'static' && draft.ipv6Gateway.trim()) found.set('ipv6Gateway', t('interfaces.editor.error.ipv6GatewayManagement'));
    if (draft.kind === 'pppoe' && draft.ipv4Mode === 'none' && draft.ipv6Mode === 'none') {
      found.set('ipv4', t('interfaces.editor.error.pppoeFamily'));
    }
    if (draft.ipv6Mode && draft.ipv6Mode !== 'none' && !found.has('mtu') && mtu < 1280) {
      found.set('mtu', t('interfaces.editor.error.mtuIpv6'));
    }
    if (supportsRouterAdvertisements(draft.kind, draft.ipv6Mode) && draft.raMode !== 'disabled') {
      if (draft.raRouterLifetime.trim() !== '0') {
        checkOptionalInt(draft.raRouterLifetime, 4, 9000, 'raRouterLifetime', t('interfaces.editor.error.raRouterLifetime'));
      }
      if (draft.ipv6Mode === 'static' && draft.raMode !== 'router') {
        checkOptionalInt(draft.raValidLifetime, 1, 4294967294, 'raValidLifetime', t('interfaces.editor.error.raLifetime'));
        checkOptionalInt(draft.raPreferredLifetime, 1, 4294967294, 'raPreferredLifetime', t('interfaces.editor.error.raLifetime'));
        if (!found.has('raValidLifetime') && !found.has('raPreferredLifetime') && (draft.raValidLifetime.trim() || draft.raPreferredLifetime.trim())) {
          const valid = draft.raValidLifetime.trim() ? Number(draft.raValidLifetime.trim()) : 86400;
          const preferred = draft.raPreferredLifetime.trim() ? Number(draft.raPreferredLifetime.trim()) : 14400;
          if (preferred > valid) {
            found.set('raPreferredLifetime', t('interfaces.editor.error.raPreferred'));
          }
        }
      }
      const pref64Err = validatePref64(draft.raPref64);
      if (pref64Err) found.set('raPref64', pref64Err);
      if (draft.raDnsOverride) {
        const dnsErr = validateRaDnsServers(draft.raDnsServers);
        if (dnsErr) found.set('raDnsServers', dnsErr);
        if (words(draft.raDnsSearchDomains).length > 8) found.set('raDnsSearchDomains', t('interfaces.editor.error.raSearchDomains'));
      }
    }
    return found;
  }

  async function send(operations: ConfigBatchOperation[]) {
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      if (operations.length > 0) await onSave(operations);
      if (open.current) onClose();
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) return onSessionLost();
      const { error, behind } = serversLeftBehind(caught);
      // The engine names the DHCP server left behind, on another page; what to do about it is said here.
      const refusal = (fields: Map<string, string>) => [saveFailure(error, fields, t('interfaces.noun')), behind && t('interfaces.editor.dhcpOutside')].filter(Boolean).join(' ');
      if (!open.current) return onAbandoned(refusal(new Map()));
      const fields = foldHiddenRaErrors(interfaceErrors(error, operations), draft);
      setErrors(fields);
      setFailure(refusal(fields));
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const found = check();
    if (found.size > 0) {
      setErrors(found);
      setFailure('');
      return;
    }
    void send(interfaceOperations(draft, link, segment ?? unbound.find((item) => item.value.id === draft.bind), live, snapshot));
  }

  function remove() {
    if (!link) return;
    if (!removing) {
      setRemoving(true);
      if (blockers.length > 0) requestAnimationFrame(() => cancelRef.current?.focus());
      return;
    }
    void send(removeOperations(link, segment));
  }

  const title = link ? t('interfaces.editor.title.edit', { name: link.value.name }) : newKind ? newKindTitle[newKind] : t('interfaces.editor.title.add', { name: live?.name ?? '' });
  const mac = link ? link.value.permanentMac : live?.permanentAddress;
  const assignedDescription = managed
    ? t('interfaces.editor.assigned.managed')
    : master && !segment
      ? t('interfaces.editor.assigned.member', { name: master.name })
      : t('interfaces.editor.assigned.description');
  return (
    <Drawer opened onClose={onClose} position="right" size="md" title={title} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
      <form ref={formRef} onSubmit={submit} noValidate>
        <Stack>
          {failure && <SaveAlert ref={failureRef} title={t('interfaces.editor.failure')}>{failure}</SaveAlert>}
          {/* Focus starts on the warning, so whoever hears the page hears it before the fields. */}
          {managed && (
            <Alert color="yellow" title={t('interfaces.editor.managed.title')} tabIndex={-1} data-autofocus>
              {t('interfaces.editor.managed.body')}
            </Alert>
          )}
          {!link && <Text size="sm" c="dimmed">{newKind ? t('interfaces.editor.addsVirtual') : t('interfaces.editor.addsPort')}</Text>}
          {/* While a removal waits for its confirmation, nothing else is edited. */}
          <Fieldset variant="unstyled" disabled={busy || removing}>
            <Stack>
              <Fieldset legend={t('interfaces.editor.legend.interface')}>
                <Stack gap="xs">
                  <Group align="flex-start" wrap="nowrap">
                    <TextInput className="grow" data-autofocus={managed ? undefined : true} label={t('interfaces.editor.name')} maxLength={128} required value={draft.name} error={errors.get('name')}
                      onChange={(event) => {
                        const name = event.currentTarget.value;
                        setDraft((current) => ({ ...current, name, ...(!link && !live && current.segmentName === current.name ? { segmentName: name } : {}) }));
                      }} />
                    <TextInput w="6rem" classNames={mono} label={mtuLabel} inputMode="numeric" required value={draft.mtu} error={errors.get('mtu')} onChange={(event) => { mtuEdited.current = true; set({ mtu: event.currentTarget.value }); }} />
                  </Group>
                  {(draft.kind === 'vlan' || draft.kind === 'pppoe') && (
                    <Select label={t('interfaces.editor.parent')} placeholder={t('interfaces.editor.choose')} required searchable allowDeselect={false} data={parentOptions} value={draft.parent || null} error={errors.get('parent')} nothingFoundMessage={t('interfaces.editor.noEligible')}
                      description={parentOptions.length === 0
                        ? t('interfaces.editor.parent.none')
                        : draft.kind === 'vlan'
                          ? t('interfaces.editor.parent.vlan')
                          : t('interfaces.editor.parent.pppoe')}
                      onChange={(value) => {
                        const parentId = value ?? '';
                        const parent = snapshot.value.links.find((item) => item.id === parentId);
                        const overhead = draft.kind === 'pppoe' ? 8 : 0;
                        setDraft((current) => ({
                          ...current,
                          parent: parentId,
                          ...(!link && !mtuEdited.current && parent ? { mtu: String(Math.min(1500 - overhead, Math.max(68, parent.mtu - overhead))) } : {}),
                        }));
                      }} />
                  )}
                  {draft.kind === 'vlan' && (
                    <TextInput classNames={mono} label={t('interfaces.editor.vlanId')} description={t('interfaces.editor.vlanId.description')} inputMode="numeric" required placeholder="20" value={draft.vlanId} error={errors.get('vlanId')} onChange={(event) => set({ vlanId: event.currentTarget.value })} />
                  )}
                  {draft.kind === 'pppoe' && (
                    <>
                      {pppoeParentHasDhcp4 && (
                        <Alert color="yellow" role="status" title={t('interfaces.editor.parentDhcp.title')}>
                          {t('interfaces.editor.parentDhcp.body')}
                        </Alert>
                      )}
                      <TextInput classNames={mono} label={t('interfaces.editor.pppoeUsername')} autoComplete="off" required value={draft.pppoeUsername} error={errors.get('pppoeUsername')} onChange={(event) => set({ pppoeUsername: event.currentTarget.value })} />
                      {pppoePasswordUnresolved && (
                        <Alert color="yellow" role="status" title={t('interfaces.editor.passwordUnresolved.title')}>
                          {t('interfaces.editor.passwordUnresolved.before')}<Text span ff="monospace" inherit>{link?.value.password?.secret}</Text>{t('interfaces.editor.passwordUnresolved.after')}
                        </Alert>
                      )}
                      <PasswordInput classNames={mono} label={t('interfaces.editor.pppoePassword')} autoComplete="new-password" required={pppoePasswordRequired}
                        placeholder={link && !pppoePasswordUnresolved ? t('interfaces.editor.pppoePassword.keep') : undefined}
                        description={link?.value.password?.isSet ? t('interfaces.editor.pppoePassword.stored', { secret: link.value.password.secret }) : undefined}
                        value={draft.pppoePassword} error={errors.get('pppoePassword')} onChange={(event) => set({ pppoePassword: event.currentTarget.value })} />
                    </>
                  )}
                  {draft.kind === 'bridge' && (
                    <>
                      <MultiSelect label={t('interfaces.editor.members')} searchable clearable clearButtonProps={{ 'aria-label': t('interfaces.editor.members.clear') }} data={memberOptions} value={draft.members} error={errors.get('members')} nothingFoundMessage={t('interfaces.editor.noEligible')}
                        description={memberOptions.length === 0 ? t('interfaces.editor.members.bridgeNone') : t('interfaces.editor.members.bridge')}
                        onChange={(value) => set({ members: value })} />
                      <Switch label={t('interfaces.editor.stp')} description={t('interfaces.editor.stp.description')} checked={draft.stp} error={errors.get('stp')} onChange={(event) => set({ stp: event.currentTarget.checked })} />
                      {draft.stp && (
                        <SimpleGrid cols={{ base: 1, xs: 2 }} spacing="xs" role="group" aria-label={t('interfaces.editor.stp.timers')}>
                          <TextInput classNames={mono} label={t('interfaces.editor.stpPriority')} description={t('interfaces.editor.stpPriority.description')} inputMode="numeric" placeholder="32768" value={draft.stpPriority} error={errors.get('stpPriority')} onChange={(event) => set({ stpPriority: event.currentTarget.value })} />
                          <TextInput classNames={mono} label={t('interfaces.editor.forwardDelay')} description={t('interfaces.editor.forwardDelay.description')} inputMode="numeric" placeholder="15" value={draft.forwardDelay} error={errors.get('forwardDelay')} onChange={(event) => set({ forwardDelay: event.currentTarget.value })} />
                          <TextInput classNames={mono} label={t('interfaces.editor.helloTime')} description={t('interfaces.editor.helloTime.description')} inputMode="numeric" placeholder="2" value={draft.helloTime} error={errors.get('helloTime')} onChange={(event) => set({ helloTime: event.currentTarget.value })} />
                          <TextInput classNames={mono} label={t('interfaces.editor.maxAge')} description={t('interfaces.editor.maxAge.description')} inputMode="numeric" placeholder="20" value={draft.maxAge} error={errors.get('maxAge')} onChange={(event) => set({ maxAge: event.currentTarget.value })} />
                        </SimpleGrid>
                      )}
                      <Switch label={t('interfaces.editor.snooping')} description={t('interfaces.editor.snooping.description')} checked={draft.multicastSnooping} error={errors.get('multicastSnooping')} onChange={(event) => set({ multicastSnooping: event.currentTarget.checked })} />
                    </>
                  )}
                  {draft.kind === 'bond' && (
                    <>
                      <Select label={t('interfaces.editor.bondMode')} required allowDeselect={false} data={bondModes} value={draft.bondMode || null} error={errors.get('bondMode')} onChange={(value) => set({ bondMode: (value ?? '') as BondMode | '' })} />
                      <MultiSelect label={t('interfaces.editor.members')} required searchable clearable clearButtonProps={{ 'aria-label': t('interfaces.editor.members.clear') }} data={memberOptions} value={draft.members} error={errors.get('members')} nothingFoundMessage={t('interfaces.editor.noEligiblePort')}
                        description={memberOptions.length === 0 ? t('interfaces.editor.members.bondNone') : t('interfaces.editor.members.bond')}
                        onChange={(value) => set({ members: value })} />
                      {draft.bondMode === '802.3ad' && (
                        <NativeSelect label={t('interfaces.editor.lacpRate')} description={t('interfaces.editor.lacpRate.description')} data={lacpRates} value={draft.lacpRate} error={errors.get('lacpRate')} onChange={(event) => set({ lacpRate: event.currentTarget.value as LacpRate | '' })} />
                      )}
                      {draft.bondMode && hashPolicyModes.has(draft.bondMode) && (
                        <NativeSelect label={t('interfaces.editor.hashPolicy')} description={t('interfaces.editor.hashPolicy.description')} data={transmitHashPolicies} value={draft.transmitHashPolicy} error={errors.get('transmitHashPolicy')} onChange={(event) => set({ transmitHashPolicy: event.currentTarget.value as TransmitHashPolicy | '' })} />
                      )}
                      <TextInput classNames={mono} label={t('interfaces.editor.miiMonitor')} description={t('interfaces.editor.miiMonitor.description')} inputMode="numeric" placeholder="0" value={draft.miiMonitorMs} error={errors.get('miiMonitorMs')} onChange={(event) => set({ miiMonitorMs: event.currentTarget.value })} />
                    </>
                  )}
                  {draft.kind === 'ethernet' && (
                    <SimpleGrid cols={{ base: 1, xs: 2 }} spacing="xs" role="group" aria-label={lldpLabel}>
                      <NativeSelect label={t('interfaces.editor.lldpReceive')} description={t('interfaces.editor.lldpReceive.description')} data={lldpReceiveModes} value={draft.lldp} error={errors.get('lldp')} onChange={(event) => set({ lldp: event.currentTarget.value as LldpReceiveMode })} />
                      <NativeSelect label={t('interfaces.editor.lldpEmit')} description={t('interfaces.editor.lldpEmit.description')} data={lldpEmitModes} value={draft.emitLldp} error={errors.get('emitLldp')} onChange={(event) => set({ emitLldp: event.currentTarget.value as LldpEmitMode })} />
                    </SimpleGrid>
                  )}
                  {/* A saved link shows the MAC it names, if any; a port being added, the one it will be saved with. */}
                  {mac && <Text size="sm" c="dimmed">{link?.value.kind ?? ethernetKind} · <Text span ff="monospace" inherit>{mac}</Text></Text>}
                  <Switch label={t('interfaces.editor.enabled')} checked={draft.enabled} onChange={(event) => set({ enabled: event.currentTarget.checked })} />
                  {managed && !draft.enabled && <Alert color="red" role="alert">{t('interfaces.editor.managedDisabled')}</Alert>}
                </Stack>
              </Fieldset>
              {draft.kind === 'ethernet' && <OffloadSettings api={api} mac={mac} value={draft.offloads} error={errors.get('offloads')} onSessionLost={onSessionLost} onChange={(offloads) => set({ offloads })} />}
              <Switch label={t('interfaces.editor.assigned')} checked={draft.assigned} disabled={managed || (Boolean(master) && !segment)} onChange={(event) => set({ assigned: event.currentTarget.checked })}
                description={assignedDescription} />
              {draft.kind === 'pppoe' && !draft.assigned && (
                <Alert color="yellow" role="status">
                  {t('interfaces.editor.pppoeNeedsSegment')}
                </Alert>
              )}
              {dropsSegment && (
                <Checkbox label={t('interfaces.editor.keepUnbound')} description={t('interfaces.editor.keepUnbound.description')} checked={draft.keepUnbound}
                  onChange={(event) => set({ keepUnbound: event.currentTarget.checked })} />
              )}
              {dropsSegment && !draft.keepUnbound && (
                <Alert color="red" role="alert" title={t('interfaces.editor.dropsSegment.title', { name: segment?.value.name ?? '' })}>
                  {t('interfaces.editor.dropsSegment.body')}
                </Alert>
              )}
              {draft.assigned && (
                <>
                  <Fieldset legend={t('interfaces.editor.legend.segment')}>
                    <Stack gap="xs">
                      {!segment && unbound.length > 0 && (
                        <NativeSelect label={t('interfaces.editor.bind')} description={t('interfaces.editor.bind.description')} value={draft.bind}
                          data={[{ value: '', label: t('interfaces.editor.bind.new') }, ...unbound.map((item) => ({ value: item.value.id, label: item.value.name }))]}
                          onChange={(event) => {
                            const chosen = unbound.find((item) => item.value.id === event.currentTarget.value);
                            const fresh = draftOf(link?.value, undefined, live, newKind);
                            set({ bind: event.currentTarget.value, segmentName: chosen?.value.name ?? fresh.segmentName, zone: chosen?.value.zone ?? fresh.zone });
                          }} />
                      )}
                      <TextInput label={t('interfaces.editor.segmentName')} maxLength={128} required value={draft.segmentName} error={errors.get('segmentName')} onChange={(event) => set({ segmentName: event.currentTarget.value })} />
                      <Select label={t('interfaces.editor.zone')} description={t('interfaces.editor.zone.description')} required data={zones} value={draft.zone || null} error={errors.get('zone')} allowDeselect={false}
                        renderOption={({ option }) => option.value === newZoneOption ? option.label : <ZonePill name={option.label} color={snapshot.value.zones.find((z) => z.id === option.value)?.color} />}
                        onChange={(value) => set({ zone: value ?? '' })} />
                      {draft.zone === newZoneOption && <TextInput label={t('interfaces.editor.newZone')} maxLength={128} required value={draft.newZone} error={errors.get('newZone')} onChange={(event) => set({ newZone: event.currentTarget.value })} />}
                    </Stack>
                  </Fieldset>
                  <Fieldset legend="IPv4">
                    <Stack gap="xs">
                      <NativeSelect label={t('interfaces.editor.ipv4Method')} description={managed ? t('interfaces.editor.ipv4Managed') : undefined} data={draft.ipv4Mode ? modes4 : [placeholderOption, ...modes4]} value={draft.ipv4Mode} error={errors.get('ipv4')} onChange={(event) => set({ ipv4Mode: event.currentTarget.value })} />
                      {draft.ipv4Mode === 'static' && (
                        <>
                          <TextInput classNames={mono} label={t('interfaces.editor.ipv4Addresses')} description={t('interfaces.editor.ipv4Addresses.description')} required placeholder="192.168.2.1/24" value={draft.ipv4Addresses} error={errors.get('ipv4Addresses')} onChange={(event) => set({ ipv4Addresses: event.currentTarget.value })} />
                          {/* Management has no gateway: the field shows there only to clear one it opened with, and stays while it is cleared. */}
                          {(!managed || Boolean(segment?.value.addressing.ipv4.gateway?.trim())) && <TextInput classNames={mono} label={t('interfaces.editor.ipv4Gateway')} description={managed ? t('interfaces.editor.gateway.managed') : t('interfaces.editor.gateway.description')} placeholder={managed ? undefined : '203.0.113.1'} value={draft.ipv4Gateway} error={errors.get('ipv4Gateway')} onChange={(event) => set({ ipv4Gateway: event.currentTarget.value })} />}
                        </>
                      )}
                    </Stack>
                  </Fieldset>
                  <Fieldset legend="IPv6">
                    <Stack gap="xs">
                      <NativeSelect label={t('interfaces.editor.ipv6Method')} description={managed ? t('interfaces.editor.ipv6Managed') : undefined} data={draft.ipv6Mode ? modes6 : [placeholderOption, ...modes6]} value={draft.ipv6Mode} error={errors.get('ipv6')} onChange={(event) => set({ ipv6Mode: event.currentTarget.value })} />
                      {draft.ipv6Mode === 'static' && (
                        <>
                          <TextInput classNames={mono} label={t('interfaces.editor.ipv6Addresses')} description={t('interfaces.editor.ipv6Addresses.description')} required placeholder={examples.ipv6Address} value={draft.ipv6Addresses} error={errors.get('ipv6Addresses')} onChange={(event) => set({ ipv6Addresses: event.currentTarget.value })} />
                          {(!managed || Boolean(segment?.value.addressing.ipv6.gateway?.trim())) && <TextInput classNames={mono} label={t('interfaces.editor.ipv6Gateway')} description={managed ? t('interfaces.editor.gateway.managed') : t('interfaces.editor.gateway.description')} placeholder={managed ? undefined : examples.ipv6Gateway} value={draft.ipv6Gateway} error={errors.get('ipv6Gateway')} onChange={(event) => set({ ipv6Gateway: event.currentTarget.value })} />}
                        </>
                      )}
                      {draft.ipv6Mode === 'dhcp6' && (
                        <TextInput classNames={mono} label={t('interfaces.editor.prefixLength')} description={t('interfaces.editor.prefixLength.description')} inputMode="numeric" placeholder="56" value={draft.ipv6PrefixLength} error={errors.get('ipv6PrefixLength')} onChange={(event) => set({ ipv6PrefixLength: event.currentTarget.value })} />
                      )}
                      {draft.ipv6Mode === 'delegated' && (
                        <>
                          <Select label={t('interfaces.editor.prefixFrom')} required data={prefixSources} value={draft.ipv6From || null} error={errors.get('ipv6From')} disabled={delegators.length === 0}
                            description={delegators.length === 0 ? (errors.has('ipv6From') ? undefined : t('interfaces.editor.prefixFrom.none')) : t('interfaces.editor.prefixFrom.description')}
                            onChange={(value) => set({ ipv6From: value ?? '' })} />
                          <TextInput classNames={mono} label={t('interfaces.editor.subnetId')} description={t('interfaces.editor.subnetId.description')} required placeholder="1" value={draft.ipv6SubnetId} error={errors.get('ipv6SubnetId')} onChange={(event) => set({ ipv6SubnetId: event.currentTarget.value })} />
                          <TextInput classNames={mono} label={t('interfaces.editor.staticIpv6')} description={t('interfaces.editor.staticIpv6.description')} placeholder={examples.ulaAddress} value={draft.ipv6Addresses} error={errors.get('ipv6Addresses')} onChange={(event) => set({ ipv6Addresses: event.currentTarget.value })} />
                        </>
                      )}
                      {supportsRouterAdvertisements(draft.kind, draft.ipv6Mode) && (
                        <>
                          <NativeSelect
                            label={t('interfaces.editor.ra')}
                            description={raModeDescription[draft.raMode]}
                            data={raModes}
                            value={draft.raMode}
                            error={errors.get('raMode')}
                            onChange={(event) => set({ raMode: event.currentTarget.value as RaMode })}
                          />
                          {draft.raMode !== 'disabled' && (
                            <Stack gap="xs" role="group" aria-label={t('interfaces.editor.ra.options')}>
                              <SimpleGrid cols={{ base: 1, xs: 2 }} spacing="xs">
                                <NativeSelect
                                  label={t('interfaces.editor.ra.priority')}
                                  description={t('interfaces.editor.ra.priority.description')}
                                  data={raPriorities}
                                  value={draft.raPriority}
                                  error={errors.get('raPriority')}
                                  onChange={(event) => set({ raPriority: event.currentTarget.value as '' | RaPriority })}
                                />
                                <TextInput
                                  classNames={mono}
                                  label={t('interfaces.editor.ra.routerLifetime')}
                                  description={t('interfaces.editor.ra.routerLifetime.description')}
                                  inputMode="numeric"
                                  placeholder="1800"
                                  value={draft.raRouterLifetime}
                                  error={errors.get('raRouterLifetime')}
                                  onChange={(event) => set({ raRouterLifetime: event.currentTarget.value })}
                                />
                              </SimpleGrid>
                              {draft.ipv6Mode === 'static' && draft.raMode !== 'router' && (
                                <SimpleGrid cols={{ base: 1, xs: 2 }} spacing="xs">
                                  <TextInput
                                    classNames={mono}
                                    label={t('interfaces.editor.ra.validLifetime')}
                                    description={t('interfaces.editor.ra.validLifetime.description')}
                                    inputMode="numeric"
                                    placeholder="86400"
                                    value={draft.raValidLifetime}
                                    error={errors.get('raValidLifetime')}
                                    onChange={(event) => set({ raValidLifetime: event.currentTarget.value })}
                                  />
                                  <TextInput
                                    classNames={mono}
                                    label={t('interfaces.editor.ra.preferredLifetime')}
                                    description={t('interfaces.editor.ra.preferredLifetime.description')}
                                    inputMode="numeric"
                                    placeholder="14400"
                                    value={draft.raPreferredLifetime}
                                    error={errors.get('raPreferredLifetime')}
                                    onChange={(event) => set({ raPreferredLifetime: event.currentTarget.value })}
                                  />
                                </SimpleGrid>
                              )}
                              {draft.ipv6Mode === 'delegated' && draft.raMode !== 'router' && (
                                <Text size="xs" c="dimmed">{t('interfaces.editor.ra.delegatedLifetimes')}</Text>
                              )}
                              <TextInput
                                classNames={mono}
                                label={t('interfaces.editor.ra.pref64')}
                                description={t('interfaces.editor.ra.pref64.description')}
                                placeholder={examples.pref64}
                                maxLength={64}
                                value={draft.raPref64}
                                error={errors.get('raPref64')}
                                onChange={(event) => set({ raPref64: event.currentTarget.value })}
                              />
                              <Switch
                                label={t('interfaces.editor.ra.dns')}
                                description={draft.raDnsOverride
                                  ? t('interfaces.editor.ra.dns.custom')
                                  : t('interfaces.editor.ra.dns.automatic')}
                                checked={draft.raDnsOverride}
                                onChange={(event) => set({ raDnsOverride: event.currentTarget.checked })}
                              />
                              {draft.raDnsOverride && (
                                <>
                                  <TextInput
                                    classNames={mono}
                                    label={t('interfaces.editor.ra.dnsServers')}
                                    description={t('interfaces.editor.ra.dnsServers.description')}
                                    placeholder="2606:4700:4700::1111, 2001:4860:4860::8888"
                                    value={draft.raDnsServers}
                                    error={errors.get('raDnsServers')}
                                    onChange={(event) => set({ raDnsServers: event.currentTarget.value })}
                                  />
                                  <TextInput
                                    classNames={mono}
                                    label={t('interfaces.editor.ra.searchDomains')}
                                    description={t('interfaces.editor.ra.searchDomains.description')}
                                    placeholder={examples.raSearchDomains}
                                    value={draft.raDnsSearchDomains}
                                    error={errors.get('raDnsSearchDomains')}
                                    onChange={(event) => set({ raDnsSearchDomains: event.currentTarget.value })}
                                  />
                                </>
                              )}
                            </Stack>
                          )}
                        </>
                      )}
                    </Stack>
                  </Fieldset>
                  <Fieldset legend="DNS">
                    {/* With the DNS service on, the firewall's own servers are its upstreams, which a segment cannot hold. */}
                    {snapshot.value.dns ? (
                      <Text size="sm">{t('interfaces.editor.dnsService')} <Anchor href="/network/dns" target="_blank" rel="noopener noreferrer">{t('interfaces.editor.dnsService.link')}</Anchor></Text>
                    ) : (
                    <Stack gap="xs">
                      <TextInput classNames={mono} label={t('interfaces.editor.dnsServers')} description={t('interfaces.editor.dnsServers.description')} placeholder="1.1.1.1, 2606:4700:4700::1111" value={draft.dnsServers} error={errors.get('dns')} onChange={(event) => set({ dnsServers: event.currentTarget.value })} />
                      <TextInput classNames={mono} label={t('interfaces.editor.searchDomains')} description={draft.dnsServers.trim() ? undefined : t('interfaces.editor.searchDomains.needsServer')} disabled={!draft.dnsServers.trim()} placeholder={examples.searchDomains} value={draft.searchDomains} error={errors.get('searchDomains')} onChange={(event) => set({ searchDomains: event.currentTarget.value })} />
                    </Stack>
                    )}
                  </Fieldset>
                </>
              )}
            </Stack>
          </Fieldset>
          <div className="drawer-actions">
            {/* The question sits by the buttons that answer it, wherever the form is scrolled. */}
            {removing && (
              <Alert color="red" role="alert" mb="sm" title={blockers.length > 0 ? t('interfaces.editor.remove.blocked') : t('interfaces.editor.remove.confirm')}>
                {blockers.length > 0
                  ? <List size="sm">{blockers.map((blocker) => <List.Item key={blocker}>{blocker}</List.Item>)}</List>
                  : segment ? t('interfaces.editor.remove.segment', { name: segment.value.name }) : t('interfaces.editor.remove.noSegment')}
              </Alert>
            )}
            <Group justify="space-between">
              {link && !(removing && blockers.length > 0) ? <Button color="red" variant={removing ? 'filled' : 'subtle'} loading={busy && removing} onClick={remove}>{removing ? t('interfaces.editor.remove.it') : t('interfaces.editor.remove.start')}</Button> : <span />}
              <Group>
                <Button ref={cancelRef} variant="default" onClick={removing ? () => setRemoving(false) : onClose}>{t('interfaces.editor.cancel')}</Button>
                {!removing && <Button loading={busy} type="submit">{t('interfaces.editor.save')}</Button>}
              </Group>
            </Group>
          </div>
        </Stack>
      </form>
    </Drawer>
  );
}
