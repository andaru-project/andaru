// SPDX-License-Identifier: AGPL-3.0-or-later
import { createContext, useContext } from 'react';
import { type EngineMessage, locale, t } from '../i18n';
import type { Device, NetworkState, Section, TargetConfig, VLANFlow, VLANFlowVLAN } from './api';

/** A device that was not read, or not all of it: what the pages say of it is from its last reading, or missing. */
export interface Unread {
  id: string;
  /** Missing for whoever may not list the targets, when it was never read. */
  name?: string;
  driver?: string;
  error?: EngineMessage;
  /** What its last reading held; empty when it was never read. */
  deviceIds: string[];
  /** Reading it keeps failing; else it is still being read for the first time. */
  failed: boolean;
  /** What could not be read, when it is not the whole device. */
  lacks?: 'configuration' | Section[];
  /** Already its last reading lacked something. */
  incomplete?: boolean;
  /** It fails for more than a day, and can be turned off. */
  gone: boolean;
}

const day = 24 * 60 * 60 * 1000;

export function unreadDevices(state: NetworkState | null, flow: VLANFlow | null, targets: TargetConfig[]): Unread[] {
  const describe = (id: string, target = targets.find((item) => item.id === id)) => {
    const own = (state?.devices ?? []).filter((device) => device.target_id === id);
    return { id, name: target?.name || (own.length === 1 ? own[0].name : undefined), driver: target?.driver, error: target?.status?.last_error };
  };
  // The engine's clock on both sides: this computer's may be wrong.
  const now = flow ? Date.parse(flow.generated_at) : NaN;
  return [
    ...(state?.unread ?? []).map((unread): Unread => {
      const target = targets.find((item) => item.id === unread.target_id);
      return {
        ...describe(unread.target_id, target),
        deviceIds: unread.device_ids,
        failed: unread.failed,
        lacks: unread.partial ? 'configuration' : undefined,
        incomplete: unread.incomplete,
        // Only a saved device has a version: this firewall itself, and those of a configuration file, cannot be turned off here.
        gone: !unread.partial && Boolean(target?.version) && now - Date.parse(unread.failing_since ?? '') >= day,
      };
    }),
    ...(state?.missing_parts ?? []).map(({ target_id, parts }): Unread => ({
      ...describe(target_id),
      deviceIds: (state?.devices ?? []).filter((device) => device.target_id === target_id).map((device) => device.id),
      failed: true,
      lacks: parts,
      gone: false,
    })),
  ];
}

export const UnreadContext = createContext<Unread[]>([]);
export const useUnread = () => useContext(UnreadContext);

// lacks says whether one of parts of it is missing, or all of it. Only its configuration tells its names, VLANs and zones.
const lacksOneOf = ({ lacks }: Unread, configuration: boolean, parts: Section[]) =>
  !lacks || (lacks === 'configuration' ? configuration : lacks.some((part) => parts.includes(part)));

// The parts of a reading that tell how the devices are linked, and what they are to a VLAN.
const linkParts: Section[] = ['fdb', 'lag_groups', 'lldp', 'neighbors'];
const vlanParts: Section[] = [...linkParts, 'radios', 'segments', 'zones'];

export const unreadForLinks = (unread: Unread[]) => unread.filter((u) => lacksOneOf(u, false, [...linkParts, 'radios']));
export const unreadForVlans = (unread: Unread[]) => unread.filter((u) => lacksOneOf(u, true, vlanParts));
export const unreadForClients = (unread: Unread[]) => unread.filter((u) => lacksOneOf(u, false, ['clients', 'dhcp', 'fdb', 'neighbors', 'radios']));
/** Those of which nothing at all was read. */
export const unreadWhole = (unread: Unread[]) => unread.filter((u) => !u.lacks);

/**
 * Those that a verdict on these devices depends on. One that was never read can belong to any of them, and so can one whose
 * reading lacks a part: just that part may be what tells.
 */
export const unreadOf = (unread: Unread[], deviceIds: string[]) =>
  unread.filter((u) => u.lacks || u.incomplete || u.deviceIds.length === 0 || u.deviceIds.some((id) => deviceIds.includes(id)));
export const unreadOfVlan = (unread: Unread[], vlan: VLANFlowVLAN) => unreadOf(unreadForVlans(unread), vlan.devices);

export type Reading = 'read' | 'reading' | 'failed';
/** How far the devices were read that something depends on. Failed outweighs reading. */
export const readingOf = (unread: Unread[]): Reading =>
  unread.some((u) => u.failed) ? 'failed' : unread.length > 0 ? 'reading' : 'read';

/** The flow in which a link to a device that keeps failing is not called carried any more. */
export function flowAsRead(flow: VLANFlow | null, unread: Unread[]): VLANFlow | null {
  const failed = new Set(unread.filter((u) => u.failed && !Array.isArray(u.lacks)).flatMap((u) => u.deviceIds));
  if (!flow || failed.size === 0) return flow;
  return {
    ...flow,
    vlans: flow.vlans.map((vlan) => ({
      ...vlan,
      hops: vlan.hops.map((hop) => hop.state === 'carried' && (failed.has(hop.from_id) || failed.has(hop.to_id)) ? { ...hop, state: 'unverified' } : hop),
    })),
  };
}

/** Whether anything shown is from a device that can be read now. */
export const anyRead = (unread: Unread[], devices: Device[]) => {
  const lost = new Set(unreadWhole(unread).flatMap((u) => u.deviceIds));
  return devices.some((device) => !lost.has(device.id));
};

/** Text for a list without entries: usual says that there are none, which only holds when all were read. */
export function emptyText(unread: Unread[], devices: Device[], usual: string): string {
  if (unread.length === 0) return usual;
  if (anyRead(unread, devices)) return t('netplane.reading.noneOnRead');
  return t(unread.some((u) => !u.failed) ? 'netplane.reading.stillReading' : 'netplane.reading.noneRead');
}

/** What stands below a number that not every device was read for; nothing below one that is whole. */
export function numberNote(unread: Unread[], devices: Device[]): string {
  if (unread.length === 0) return '';
  if (anyRead(unread, devices)) return t('netplane.reading.onRead');
  return t(unread.some((u) => !u.failed) ? 'netplane.reading.notKnownYet' : 'netplane.reading.notRead');
}

/** What stands once at the numbers of a VLAN, clients among them: only that a device is missing in them. When none can be
 * read now, the notice of the devices says it, and what was read before stays without a note.
 * For one VLAN, only a device counts that its numbers can depend on. */
export function vlanNumbersNote(all: Unread[], devices: Device[], vlan?: VLANFlowVLAN): string {
  const unread = all.filter((u) => unreadForVlans([u]).length > 0 || unreadForClients([u]).length > 0);
  return anyRead(unread, devices) ? numberNote(vlan ? unreadOf(unread, vlan.devices) : unread, devices) : '';
}

export const readingText = (reading: Reading) => t(reading === 'failed' ? 'netplane.reading.notFully' : 'netplane.reading.notYet');

/** How many devices are named before the rest is only counted. */
export const namedAtMost = 3;

/** Names in one text: all of them up to three, else three and how many more. Those without a name are only counted. */
export function deviceNames(unread: Unread[]): string {
  const names = unread.flatMap(({ name }) => name ? [name] : []);
  if (names.length === 0) return t('netplane.reading.unnamed', { count: unread.length });
  if (names.length === unread.length && names.length <= namedAtMost) return new Intl.ListFormat(locale).format(names);
  const first = names.slice(0, namedAtMost);
  return t('netplane.reading.more', { names: new Intl.ListFormat(locale, { type: 'unit' }).format(first), count: unread.length - first.length });
}

/** Which devices keep a verdict on a VLAN open, as a sentence. Those that failed outweigh those still being read. */
export function vlanReadingText(vlan: number, unread: Unread[]): string {
  const failed = unread.filter((u) => u.failed);
  if (failed.length === 0) return t('netplane.reading.vlanReading', { vlan, names: deviceNames(unread) });
  const whole = unreadWhole(failed);
  return whole.length > 0
    ? t('netplane.reading.vlanFailed', { vlan, names: deviceNames(whole) })
    : t('netplane.reading.vlanPartlyFailed', { vlan, names: deviceNames(failed) });
}
