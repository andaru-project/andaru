import { AccordionChevron, Button, Collapse, MultiSelect, NativeSelect, NumberInput, Paper, Stack, Text, Textarea, Title } from '@mantine/core';
import { useCallback, useId, useState, type ReactNode } from 'react';
import type { ApiClient } from '../api';
import { t } from '../i18n';
import { pfbEvery, secretPayload, type PfbEvery } from '../pfblockerng';
import { useSettingsForm, type FormOnTab, type LoadedSettings } from '../pfbSettingsForm';
import { SecretField, SettingsFrame, Toggle } from '../screens/PfbSettingsForm';
import { useResource } from '../useResource';
import { dnsDefaults, dnsSettingsErrors, readDohServers, responses, saveDnsSettings, type PfbAtSuffix, type PfbDNSSettings, type PfbDNSSettingsWrite, type PfbParsing, type PfbResponse, type PfbTop1mSource } from './dnsApi';

const mono = { input: 'mono-input' };
const sources: PfbTop1mSource[] = ['tranco', 'cisco', 'openpagerank', 'majestic', 'cloudflare'];
const parsings: PfbParsing[] = ['strict', 'ports', 'lenient'];
const atSuffixes: PfbAtSuffix[] = ['honor', 'apex', 'ignore'];
const idnModes = ['off', 'confusable', 'all'] as const;
const youtubeModes = ['off', 'moderate', 'strict'] as const;
// What pfSense starts a list of TLDs with.
const commonTlds = 'com\nnet\norg\nedu\nca\nco\nio';
const commonTop1mTlds = 'com\nnet\norg\nca\nco\nio';

// namesIn are the names typed in a field, one on each line, without comments and doubles.
const namesIn = (text: string) => [...new Set(text.split('\n').map((line) => line.split('#')[0]!.trim().toLowerCase().replace(/^\.+|\.+$/g, '')).filter(Boolean))];
const domainName = /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/;
const oneLabel = /^[a-z0-9-]+$/;

interface Draft extends Omit<PfbDNSSettings, 'wildcardExclusions' | 'tlds' | 'top1mTlds' | 'cloudflareToken' | 'top1mCount'> {
  wildcardExclusions: string; tlds: string; top1mTlds: string; top1mCount: number | string; token: string; storedToken?: PfbDNSSettings['cloudflareToken'];
}
function draftOf(s: PfbDNSSettings | null): Draft {
  const { wildcardExclusions = [], tlds = [], top1mTlds = [], cloudflareToken, ...rest } = s ?? dnsDefaults;
  return { ...rest, wildcardExclusions: wildcardExclusions.join('\n'), tlds: tlds.join('\n'), top1mTlds: top1mTlds.join('\n'), token: '', storedToken: cloudflareToken };
}

// Section is a part of the settings under its title.
function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <Paper withBorder p="md" component="section" aria-labelledby={id}>
      <Stack gap="sm"><Title order={3} size="h5" id={id}>{title}</Title>{children}</Stack>
    </Paper>
  );
}

// DohServers chooses which DNS over HTTPS servers are blocked: all, or those chosen. Without their list, those chosen can go.
function DohServers({ api, value, error, readOnly, onChange, onSessionLost }: { api: ApiClient; value: string[]; error?: string; readOnly: boolean; onChange(value: string[]): void; onSessionLost(): void }) {
  const known = useResource(useCallback(() => readDohServers(api), [api]), onSessionLost);
  return (
    <MultiSelect label={t('pfb.dns.settings.dohServers')} description={t('pfb.dns.settings.dohServers.help')} placeholder={value.length === 0 ? t('pfb.dns.settings.dohServers.all') : undefined} maw={480}
      data={[...new Set([...(known.data ?? []), ...value])]} value={value} error={error || known.error} readOnly={readOnly} searchable clearable maxDropdownHeight={320} nothingFoundMessage={t('pfb.dns.settings.dohServers.none')} onChange={onChange} />
  );
}

// DnsSettingsForm are the settings of all DNS groups, and what is blocked without one.
export function DnsSettingsForm({ api, loaded, readSeq, canWrite, shown, onRefused, onSaved, onConflict, onSessionLost }: FormOnTab & {
  api: ApiClient; loaded: LoadedSettings<PfbDNSSettings>; readSeq: { current: number }; canWrite: boolean; onSaved(answer: LoadedSettings<PfbDNSSettings>): void; onConflict(): void; onSessionLost(): void;
}) {
  const form = useSettingsForm<PfbDNSSettings, PfbDNSSettingsWrite, Draft>({
    loaded, readSeq, draftOf, shown, onRefused, onSaved, onConflict, onSessionLost, errorsOf: dnsSettingsErrors, save: (base, changes, version) => saveDnsSettings(api, base, changes, version),
  });
  const { draft, patch, err } = form;
  const readOnly = !canWrite;
  const [more, setMore] = useState(false);
  const inMore = ['parsing', 'shortRegex', 'sharedSuffixes', 'allowSharedSuffixes', 'feedsAtPublicSuffixes', 'feedsAtSharedSuffixes'].some((key) => err(key));
  const open = more || inMore || readOnly;
  const cloudflare = draft.top1mSource === 'cloudflare';

  const check = () => {
    const found = new Map<string, string>();
    const names = (key: 'wildcardExclusions' | 'tlds' | 'top1mTlds', on: boolean, pattern: RegExp, empty?: string) => {
      const all = on ? namesIn(draft[key]) : [];
      const wrong = all.find((name) => !pattern.test(name));
      if (wrong) found.set(key, t(pattern === oneLabel ? 'pfb.dns.settings.check.tld' : 'pfb.dns.settings.check.name', { name: wrong }));
      else if (on && empty && all.length === 0) found.set(key, empty);
    };
    names('wildcardExclusions', draft.wildcard, domainName);
    names('top1mTlds', draft.top1m, oneLabel, t('pfb.dns.settings.check.tlds'));
    names('tlds', draft.tldAllow, domainName, t('pfb.dns.settings.check.tlds'));
    const count = Number(draft.top1mCount);
    if (draft.top1m && !(Number.isInteger(count) && count >= 1 && count <= 1_000_000)) found.set('top1mCount', t('pfb.dns.settings.check.count'));
    if (draft.top1m && cloudflare && !draft.token && !draft.storedToken) found.set('cloudflareToken', t('pfb.dns.settings.check.token'));
    return found;
  };
  const change = (): Partial<PfbDNSSettingsWrite> => {
    const { wildcardExclusions, tlds, top1mTlds, top1mCount, top1mSource, token, storedToken, idnMalicious, idnSuspicious, dohServers, ...rest } = draft;
    // What is hidden is no change: it stays as it was saved, and the form says itself what the engine has against it.
    return {
      ...rest,
      ...(draft.wildcard ? { wildcardExclusions: namesIn(wildcardExclusions) } : {}),
      ...(draft.tldAllow ? { tlds: namesIn(tlds) } : {}),
      ...(draft.idn === 'confusable' ? { idnMalicious, idnSuspicious } : {}),
      ...(draft.blockDoh ? { dohServers } : {}),
      ...(draft.top1m ? { top1mTlds: namesIn(top1mTlds), top1mCount: Number(top1mCount), top1mSource, cloudflareToken: cloudflare ? secretPayload(token, storedToken, 'pfb_cloudflare') : undefined } : {}),
    };
  };
  const area = (key: 'wildcardExclusions' | 'tlds' | 'top1mTlds', label: string, description: string) => (
    <Textarea label={label} description={description} classNames={mono} autosize minRows={3} maxRows={12} spellCheck={false} readOnly={readOnly} value={draft[key]} error={err(key)} onChange={(e) => patch({ [key]: e.currentTarget.value })} />
  );
  const atSuffix = (key: 'feedsAtPublicSuffixes' | 'feedsAtSharedSuffixes') => (
    <NativeSelect label={t(`pfb.dns.settings.${key}`)} description={t(`pfb.dns.settings.${key}.help`)} w="fit-content" maw="100%" data={atSuffixes.map((v) => ({ value: v, label: t(`pfb.dns.atSuffix.${v}`) }))} value={draft[key]} error={err(key)}
      onChange={(e) => patch({ [key]: e.currentTarget.value as PfbAtSuffix })} />
  );

  return (
    <SettingsFrame form={form} canWrite={canWrite} saveLabel={t('pfb.dns.settings.save')} onSubmit={(e) => void form.submit(e, check, change)}>
      <Stack>
        <Section title={t('pfb.dns.settings.groups')}>
          <NativeSelect label={t('pfb.dns.response')} w="fit-content" maw="100%" data={responses.map((v) => ({ value: v, label: t(`pfb.dns.response.${v}`) }))} value={draft.response} error={err('response')} onChange={(e) => patch({ response: e.currentTarget.value as PfbResponse })} />
          <Toggle readOnly={readOnly} label={t('pfb.dns.settings.wildcard')} description={t('pfb.dns.settings.wildcard.help')} checked={draft.wildcard} error={err('wildcard')} onChange={(wildcard) => patch({ wildcard })} />
          {draft.wildcard && area('wildcardExclusions', t('pfb.dns.settings.wildcardExclusions'), t('pfb.dns.settings.wildcardExclusions.help'))}
          <Toggle readOnly={readOnly} label={t('pfb.dns.settings.cname')} description={t('pfb.dns.settings.cname.help')} checked={draft.cnameValidation} error={err('cnameValidation')} onChange={(cnameValidation) => patch({ cnameValidation })} />
          <NativeSelect label={t('pfb.dns.settings.categories')} description={t('pfb.dns.settings.categories.help')} w="fit-content" maw="100%" data={pfbEvery.map((v) => ({ value: v, label: t(`pfb.every.${v}`) }))} value={draft.categories} error={err('categories')}
            onChange={(e) => patch({ categories: e.currentTarget.value as PfbEvery })} />
        </Section>
        <Section title={t('pfb.dns.settings.top1m.title')}>
          <Toggle readOnly={readOnly} label={t('pfb.dns.top1m')} description={t('pfb.dns.settings.top1m.help')} checked={draft.top1m} error={err('top1m')} onChange={(top1m) => patch({ top1m, ...(top1m && !draft.top1mTlds.trim() ? { top1mTlds: commonTop1mTlds } : {}) })} />
          {draft.top1m && (
            <>
              <NativeSelect label={t('pfb.dns.settings.top1mSource')} w="fit-content" maw="100%" data={sources.map((v) => ({ value: v, label: t(`pfb.dns.top1mSource.${v}`) }))} value={draft.top1mSource} error={err('top1mSource')}
                onChange={(e) => patch({ top1mSource: e.currentTarget.value as PfbTop1mSource })} />
              {cloudflare && <SecretField label={t('pfb.dns.settings.token')} description={t('pfb.dns.settings.token.help')} stored={draft.storedToken} value={draft.token} error={err('cloudflareToken')} onChange={(token) => patch({ token })} />}
              <NumberInput label={t('pfb.dns.settings.top1mCount')} description={t(cloudflare ? 'pfb.dns.settings.top1mCount.cloudflare' : 'pfb.dns.settings.top1mCount.help')} w={{ base: '100%', xs: 240 }} min={1} max={1_000_000} clampBehavior="none" allowDecimal={false} thousandSeparator readOnly={readOnly} value={draft.top1mCount} error={err('top1mCount')} onChange={(top1mCount) => patch({ top1mCount })} />
              {area('top1mTlds', t('pfb.dns.settings.top1mTlds'), t('pfb.dns.settings.top1mTlds.help'))}
            </>
          )}
        </Section>
        <Section title={t('pfb.dns.settings.names')}>
          <Text size="sm" c="dimmed">{t('pfb.dns.settings.names.intro')}</Text>
          <Toggle readOnly={readOnly} label={t('pfb.dns.settings.tldAllow')} description={t('pfb.dns.settings.tldAllow.help')} checked={draft.tldAllow} error={err('tldAllow')} onChange={(tldAllow) => patch({ tldAllow, ...(tldAllow && !draft.tlds.trim() ? { tlds: commonTlds } : {}) })} />
          {draft.tldAllow && area('tlds', t('pfb.dns.settings.tlds'), t('pfb.dns.settings.tlds.help'))}
          <NativeSelect label={t('pfb.dns.settings.idn')} description={t('pfb.dns.settings.idn.help')} w="fit-content" maw="100%" data={idnModes.map((v) => ({ value: v, label: t(`pfb.dns.idn.${v}`) }))} value={draft.idn} error={err('idn')}
            onChange={(e) => patch({ idn: e.currentTarget.value as Draft['idn'] })} />
          {draft.idn === 'confusable' && (
            <>
              <Toggle readOnly={readOnly} label={t('pfb.dns.settings.idnMalicious')} description={t('pfb.dns.settings.idnMalicious.help')} checked={draft.idnMalicious} error={err('idnMalicious')} onChange={(idnMalicious) => patch({ idnMalicious })} />
              <Toggle readOnly={readOnly} label={t('pfb.dns.settings.idnSuspicious')} description={t('pfb.dns.settings.idnSuspicious.help')} checked={draft.idnSuspicious} error={err('idnSuspicious')} onChange={(idnSuspicious) => patch({ idnSuspicious })} />
            </>
          )}
        </Section>
        <Section title={t('pfb.dns.settings.sites')}>
          <Toggle readOnly={readOnly} label={t('pfb.dns.settings.safeSearch')} description={t('pfb.dns.settings.safeSearch.help')} checked={draft.safeSearch} error={err('safeSearch')} onChange={(safeSearch) => patch({ safeSearch })} />
          <NativeSelect label={t('pfb.dns.settings.youtube')} description={t('pfb.dns.settings.youtube.help')} w="fit-content" maw="100%" data={youtubeModes.map((v) => ({ value: v, label: t(`pfb.dns.youtube.${v}`) }))} value={draft.youtube} error={err('youtube')}
            onChange={(e) => patch({ youtube: e.currentTarget.value as Draft['youtube'] })} />
          <Toggle readOnly={readOnly} label={t('pfb.dns.settings.blockDoh')} description={t('pfb.dns.settings.blockDoh.help')} checked={draft.blockDoh} error={err('blockDoh')} onChange={(blockDoh) => patch({ blockDoh })} />
          {draft.blockDoh && <DohServers api={api} value={draft.dohServers ?? []} error={err('dohServers')} readOnly={readOnly} onChange={(names) => patch({ dohServers: names.length > 0 ? names : undefined })} onSessionLost={onSessionLost} />}
        </Section>
        <div>
          {!readOnly && <Button variant="subtle" size="xs" px={0} aria-expanded={open} aria-controls="pfb-dns-more" leftSection={<AccordionChevron className="nav-chevron" data-open={open || undefined} aria-hidden />} onClick={() => setMore(!open)}>{t(open ? 'pfb.list.lessOptions' : 'pfb.list.moreOptions')}</Button>}
          <Collapse id="pfb-dns-more" expanded={open} transitionDuration={inMore ? 0 : undefined}>
            <Section title={t('pfb.dns.settings.reading')}>
              <NativeSelect label={t('pfb.dns.settings.parsing')} description={t(`pfb.dns.parsing.${draft.parsing}.help`)} w="fit-content" maw="100%" data={parsings.map((v) => ({ value: v, label: t(`pfb.dns.parsing.${v}`) }))} value={draft.parsing} error={err('parsing')}
                onChange={(e) => patch({ parsing: e.currentTarget.value as PfbParsing })} />
              <Toggle readOnly={readOnly} label={t('pfb.dns.settings.shortRegex')} description={t('pfb.dns.settings.shortRegex.help')} checked={draft.shortRegex} error={err('shortRegex')} onChange={(shortRegex) => patch({ shortRegex })} />
              <Toggle readOnly={readOnly} label={t('pfb.dns.settings.sharedSuffixes')} description={t('pfb.dns.settings.sharedSuffixes.help')} checked={draft.sharedSuffixes} error={err('sharedSuffixes')} onChange={(sharedSuffixes) => patch({ sharedSuffixes })} />
              <Toggle readOnly={readOnly} label={t('pfb.dns.settings.allowSharedSuffixes')} description={t('pfb.dns.settings.allowSharedSuffixes.help')} checked={draft.allowSharedSuffixes} error={err('allowSharedSuffixes')} onChange={(allowSharedSuffixes) => patch({ allowSharedSuffixes })} />
              {atSuffix('feedsAtPublicSuffixes')}
              {atSuffix('feedsAtSharedSuffixes')}
            </Section>
          </Collapse>
        </div>
      </Stack>
    </SettingsFrame>
  );
}
