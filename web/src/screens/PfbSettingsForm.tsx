import { Alert, Anchor, Button, Fieldset, Group, NativeSelect, PasswordInput, Stack, Switch, Text } from '@mantine/core';
import { useRef, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router';
import { t } from '../i18n';
import { hourOptions, minuteOptions, weekdayOptions, type PfbSlot } from '../pfblockerng';
import { useFocusRefused } from '../pfbSettingsForm';
import type { SecretView } from '../types';

// SettingsFrame is the form around part of the settings: what became of the last save, the fields, and the buttons.
export function SettingsFrame({ form, canWrite, saveLabel, onSubmit, children }: {
  form: { frame: { focusTick: number; shown?: boolean; failure: string; done: boolean; busy: boolean; dirty: boolean; remoteChanged: boolean; onDismiss(): void; reset(): void } };
  canWrite: boolean; saveLabel: string; onSubmit(event: FormEvent): void; children: ReactNode;
}) {
  const { focusTick, shown, failure, done, busy, dirty, remoteChanged, onDismiss, reset } = form.frame;
  const formRef = useRef<HTMLFormElement>(null);
  useFocusRefused(formRef, focusTick, shown);
  return (
    <form ref={formRef} onSubmit={onSubmit} noValidate>
      <Stack>
        {failure && <Alert color="red" role="alert" title={t('pfb.settings.notSaved')}>{failure}</Alert>}
        {remoteChanged && <Alert color="yellow" role="status" title={t('pfb.settings.remote.title')}>{t('pfb.settings.remote.text')}</Alert>}
        {done && <Alert color="green" role="status" title={t('pfb.settings.saved')} withCloseButton onClose={onDismiss}><Linked text={(place) => t('pfb.settings.savedText', { place })} to="/changes" place={t('nav.changes')} /></Alert>}
        <Fieldset variant="unstyled" disabled={busy || !canWrite} className={canWrite ? undefined : 'pfb-read-only'}>{children}</Fieldset>
        {canWrite ? (
          <Group justify="flex-end">
            {dirty && <Button variant="default" disabled={busy} onClick={reset}>{t('common.reset')}</Button>}
            <Button type="submit" loading={busy} disabled={!dirty}>{saveLabel}</Button>
          </Group>
        ) : <Text size="sm" c="dimmed">{t('pfb.settings.readOnly')}</Text>}
      </Stack>
    </form>
  );
}

// Toggle is a switch, or for somebody who may not change it, its state as words: a disabled switch reads as off.
export function Toggle({ readOnly, label, description, checked, error, disabled, onChange }: {
  readOnly: boolean; label: string; description?: ReactNode; checked: boolean; error?: string; disabled?: boolean; onChange(checked: boolean): void;
}) {
  if (readOnly) {
    return (
      <Stack gap={0}>
        <Text size="sm">{t('pfb.toggle.readOnly', { label, state: t(checked ? 'common.on' : 'common.off') })}</Text>
        {description && <Text size="xs" c="dimmed">{description}</Text>}
      </Stack>
    );
  }
  return <Switch label={label} description={description} checked={checked} error={error} disabled={disabled} aria-invalid={error ? true : undefined} onChange={(e) => onChange(e.currentTarget.checked)} />;
}

// SlotFields picks a quarter hour of the week, of which only the parts that count are shown.
export function SlotFields({ slot, weekday = true, hour = true, onChange }: { slot: PfbSlot; weekday?: boolean; hour?: boolean; onChange(slot: PfbSlot): void }) {
  const set = (change: Partial<PfbSlot>) => onChange({ ...slot, ...change });
  return (
    <Group gap="xs" align="flex-end" wrap="wrap">
      {weekday && <NativeSelect label={t('pfb.slot.weekday')} data={weekdayOptions()} value={String(slot.weekday)} onChange={(e) => set({ weekday: Number(e.currentTarget.value) })} />}
      {hour && <NativeSelect label={t('pfb.slot.hour')} data={hourOptions} value={String(slot.hour)} onChange={(e) => set({ hour: Number(e.currentTarget.value) })} />}
      <NativeSelect label={t('pfb.slot.minute')} data={minuteOptions} value={String(slot.minute)} onChange={(e) => set({ minute: Number(e.currentTarget.value) })} />
    </Group>
  );
}

// A secret that is written only: blank keeps the stored value, and a stored one can be removed. A reference whose value
// was not restored is still stored: it is kept unless it is replaced or removed.
export function SecretField({ label, description, stored, value, dropped, error, onChange, onDrop }: {
  label: string; description?: string; stored?: SecretView; value: string; dropped?: boolean; error?: string; onChange(value: string): void; onDrop?(): void;
}) {
  return (
    <Stack gap={4}>
      {stored?.unresolved && <Text size="xs" c="orange">{t('pfb.secret.unresolved')}</Text>}
      <Group gap="xs" align="flex-end" wrap="wrap">
        <PasswordInput className="grow" label={label} description={description} autoComplete="new-password" disabled={dropped} placeholder={stored?.isSet ? t('pfb.secret.keep') : undefined} value={value} error={error} aria-invalid={error ? true : undefined}
          onChange={(e) => onChange(e.currentTarget.value)} />
        {stored && onDrop && <Button size="xs" variant="subtle" color={dropped ? 'gray' : 'red'} onClick={onDrop}>{t(dropped ? 'pfb.secret.keepIt' : 'pfb.secret.remove')}</Button>}
      </Group>
      {dropped && <Text size="xs" c="dimmed">{t('pfb.secret.removed')}</Text>}
    </Stack>
  );
}

// CrowdSecOn says that CrowdSec is on, where a page says that no group is: that alone reads as if nothing were blocked.
export function CrowdSecOn({ link }: { link: boolean }) {
  const place = t('pfb.page.crowdsec');
  return link ? <Linked text={(mark) => t('pfb.crowdsec.onAlone', { place: mark })} to="/pfblockerng/ip?tab=crowdsec" place={place} /> : <>{t('pfb.crowdsec.onAlone', { place })}</>;
}

// Linked is a text with a page named in it as a link: the {place} placeholder marks where, wherever the language puts it. A page of
// somebody else's, by its href, opens beside this one.
export function Linked({ text, to, href, onClick, place }: { text(place: string): string; to?: string; href?: string; onClick?(): void; place: string }) {
  const mark = '\u0000';
  const [before, after] = text(mark).split(mark);
  if (after === undefined) return before;
  // A place on the same page, such as a tab, is a button.
  let anchor = <Anchor component="button" type="button" fz="inherit" onClick={onClick}>{place}</Anchor>;
  if (to) anchor = <Anchor component={Link} to={to} inherit>{place}</Anchor>;
  if (href) anchor = <Anchor href={href} target="_blank" rel="noopener noreferrer" fz="inherit">{place}</Anchor>;
  return <>{before}{anchor}{after}</>;
}
