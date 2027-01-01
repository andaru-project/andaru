import { Box, Button, Group, Select, Text, TextInput } from '@mantine/core';
import { useMediaQuery } from '@mantine/hooks';
import { useEffect, useRef, useState } from 'react';
import { logFilterNames, type LogFilters, packetActions } from '../firewallLog';
import { t } from '../i18n';
import { parseIp } from '../networkHelpers';
import { crowdsecID } from '../pfblockerng';

// CrowdSec's rules stand with the groups, under one ID that is never deleted.
const kind = (id: string) => (id === crowdsecID ? 'ipl_' : /^(?:pfw|ipl)_/.exec(id)?.[0] ?? 'rul_');
const deletedName = (id: string) => ({ pfw_: t('logs.filter.deletedPortForward', { id }), ipl_: t('logs.filter.deletedGroup', { name: id }) })[kind(id)] ?? t('logs.filter.deletedRule', { id });
const policyName = (id: string) => ({ 'policy:input': t('logs.filter.policyInput'), 'policy:forward': t('logs.filter.policyForward') })[id];

// A field whose value counts once it is valid, with Enter or when the field is left.
function TextFilter({ label, value, error, w, inputMode, onChange }: { label: string; value: string; error(text: string): string | undefined; w: string; inputMode?: 'numeric'; onChange(value: string): void }) {
  const [draft, setDraft] = useState(value);
  const [checked, setChecked] = useState(value);
  const [current, setCurrent] = useState(value);
  if (current !== value) {
    setCurrent(value);
    setDraft(value);
    setChecked(value);
  }
  const text = draft.trim();
  const commit = () => {
    setChecked(text);
    if (text !== value && (!text || !error(text))) onChange(text);
  };
  return <TextInput label={label} w={w} value={draft} error={text && text === checked ? error(text) : undefined} errorProps={{ role: 'alert' }} inputMode={inputMode} autoComplete="off" spellCheck={false} onChange={(event) => setDraft(event.currentTarget.value)} onBlur={commit} onKeyDown={(event) => { if (event.key === 'Enter') commit(); }} />;
}

// The filters of the firewall log. names are those of the rules, port forwards and pfBlockerNG groups, undefined while they are not known;
// seen are those that the entries on the page name, by ID, with what to call them, if the entry says.
export function FirewallLogFilters({ filters, names, seen, onChange }: { filters: LogFilters; names: Map<string, string> | undefined; seen: Map<string, string | undefined>; onChange(filters: LogFilters): void }) {
  const phone = useMediaQuery('(max-width: 36em)', false, { getInitialValueInEffect: false });
  const [open, setOpen] = useState(false);
  // Where the focus goes when the button that had it is gone.
  const toggle = useRef<HTMLButtonElement>(null);
  const action = useRef<HTMLInputElement>(null);
  const on = logFilterNames.filter((name) => filters[name]);
  // A tap on a button leaves the field and presses the button before the page is drawn again: each change builds on the last.
  const latest = useRef(filters);
  useEffect(() => { latest.current = filters; });
  const set = (name: keyof LogFilters, value: string | null) => {
    latest.current = { ...latest.current, [name]: value ?? undefined };
    onChange(latest.current);
  };
  const focus = () => (phone ? toggle : action).current?.focus();
  // Clearing empties the text fields too, also of what was never a filter as it is wrong.
  const [clears, setClears] = useState(0);
  const clearAll = () => {
    // First, as leaving a field makes a filter of it.
    focus();
    latest.current = {};
    setClears(clears + 1);
    onChange({});
  };

  const nameOf = (id: string) => (id === crowdsecID ? t('pfb.crowdsec.title') : undefined) ?? names?.get(id) ?? seen.get(id) ?? (names ? deletedName(id) : id);
  const ids = [...new Set([...(names?.keys() ?? []), ...seen.keys(), ...(filters.rule ? [filters.rule] : [])])].filter((id) => !policyName(id));
  const items = (of: string) => ids.filter((id) => kind(id) === of).map((value) => ({ value, label: nameOf(value) }));
  const deciders = [
    { group: t('logs.filter.rules'), items: items('rul_') },
    { group: t('logs.filter.portForwards'), items: items('pfw_') },
    { group: t('logs.filter.groups'), items: items('ipl_') },
    { group: t('logs.filter.policies'), items: ['policy:input', 'policy:forward'].map((value) => ({ value, label: policyName(value)! })) },
  ].filter((group) => group.items.length > 0);
  const shown = (name: keyof LogFilters, value: string) => ({
    action: packetActions[value]?.label() ?? value,
    address: value,
    port: t('logs.filter.portOn', { port: value }),
    rule: policyName(value) ?? nameOf(value),
  })[name];
  const clear = on.length > 0 && <Button variant="subtle" onClick={clearAll}>{t('logs.filter.clear')}</Button>;
  return (
    <>
      {phone && (
        <Group gap="xs">
          <Button ref={toggle} variant="default" aria-expanded={open} onClick={() => setOpen(!open)}>{on.length > 0 ? t('logs.filter.toggleOn', { count: on.length }) : t('logs.filter.toggle')}</Button>
          {on.map((name) => <Button key={name} size="compact-sm" variant="light" maw="100%" rightSection={<span aria-hidden>×</span>} aria-label={t('logs.filter.remove', { filter: shown(name, filters[name]!) })} onClick={() => { focus(); set(name, null); }}><Text span inherit truncate>{shown(name, filters[name]!)}</Text></Button>)}
          {clear}
        </Group>
      )}
      {(!phone || open) && (
        <Group align="flex-start" wrap="wrap">
          <Select ref={action} label={t('logs.filter.action')} w="10rem" clearable placeholder={t('logs.filter.any')} value={filters.action ?? null} data={Object.entries(packetActions).map(([value, { label }]) => ({ value, label: label() }))} onChange={(value) => set('action', value)} />
          <TextFilter key={`address${clears}`} label={t('logs.filter.address')} w="15rem" value={filters.address ?? ''} error={(text) => (parseIp(text) ? undefined : t('logs.filter.addressWrong'))} onChange={(value) => set('address', value)} />
          <TextFilter key={`port${clears}`} label={t('logs.filter.port')} w="6rem" inputMode="numeric" value={filters.port ?? ''} error={(text) => (/^(0|[1-9]\d{0,4})$/.test(text) && Number(text) <= 65535 ? undefined : t('logs.filter.portWrong'))} onChange={(value) => set('port', value)} />
          <Select label={t('logs.filter.rule')} w="18rem" clearable searchable nothingFoundMessage={t('logs.filter.noMatch')} placeholder={t('logs.filter.any')} value={filters.rule ?? null} data={deciders} onChange={(value) => set('rule', value)} />
          {!phone && clear && <Box mt="1.55rem">{clear}</Box>}
        </Group>
      )}
    </>
  );
}
