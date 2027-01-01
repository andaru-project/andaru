import { Alert, Badge, Button, Fieldset, Group, Modal, PasswordInput, ScrollArea, Stack, Table, Text, Textarea, TextInput, Title } from '@mantine/core';
import { useRef, useState, type FormEvent } from 'react';
import { ApiClient, ApiError, saveFailure } from '../api';
import { t } from '../i18n';
import { familyName, pfbErrors, secretPayload, type PfbCredentials, type PfbCredentialsWrite, type PfbFeed, type PfbScript } from '../pfblockerng';
import { useFocusRefused } from '../pfbSettingsForm';
import type { SavedObject } from '../types';

const mono = { input: 'mono-input' };

// --- Scripts

const scriptName = /^(ip|dnsbl)_pre_[A-Za-z0-9_]{1,64}\.star$/;

export function ScriptModal({ api, saved, kind = 'ip', index, onClose, onSaved, onConflict, onSessionLost, readOnly = false }: {
  // onConflict: a save met a change made elsewhere; the page reads again, as for a list.
  // kind is what a new script is for: feeds of addresses or of names.
  api: ApiClient; saved?: SavedObject<PfbScript>; kind?: 'ip' | 'dnsbl'; index: number; onClose(): void; onSaved(script: SavedObject<PfbScript>): void; onConflict(): void; onSessionLost(): void; readOnly?: boolean;
}) {
  const [name, setName] = useState(saved?.value.name ?? `${kind}_pre_`);
  const [description, setDescription] = useState(saved?.value.description ?? '');
  const [content, setContent] = useState(saved?.value.content ?? '');
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const [focusTick, setFocusTick] = useState(0);
  useFocusRefused(formRef, focusTick);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const found = new Map<string, string>();
    if (!scriptName.test(name.trim())) found.set('name', t('pfb.script.check.name'));
    if (!content.trim()) found.set('content', t('pfb.script.check.content'));
    if (found.size > 0) { setErrors(found); setFailure(''); setFocusTick((n) => n + 1); return; }
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const result = await api.savePfbScript({ name: name.trim(), ...(description.trim() ? { description } : {}), content }, saved);
      onSaved(result);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (error instanceof ApiError && (error.status === 412 || error.status === 404)) onConflict();
      const fields = pfbErrors(error, 'scripts', index, /^(name|description|content)(?:\/|$)/);
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('pfb.script.what')));
      setFocusTick((n) => n + 1);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal opened onClose={() => { if (!busy) onClose(); }} title={saved ? t(readOnly ? 'pfb.list.view' : 'common.editNamed', { name: saved.value.name }) : t('pfb.script.add')} size="xl" centered lockScroll={false}
      closeOnClickOutside={!busy} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Fieldset variant="unstyled" disabled={busy}><Stack>
          {failure && <Alert color="red" role="alert" title={t('pfb.script.notSaved')}>{failure}</Alert>}
          <Text size="sm" c="dimmed">{t('pfb.script.intro')}</Text>
          <TextInput data-autofocus label={t('pfb.script.name')} description={t('pfb.script.nameHelp')} required classNames={mono} maxLength={79} readOnly={readOnly} value={name} error={errors.get('name')} onChange={(e) => setName(e.currentTarget.value)} />
          <TextInput label={t('common.description')} maxLength={4096} readOnly={readOnly} value={description} error={errors.get('description')} onChange={(e) => setDescription(e.currentTarget.value)} />
          <Textarea label={t('pfb.script.content')} readOnly={readOnly} description={t('pfb.script.contentHelp')} required classNames={mono} autosize minRows={8} maxRows={24} maxLength={65536}
            spellCheck={false} value={content} error={errors.get('content')} onChange={(e) => setContent(e.currentTarget.value)} />
          <Group justify="flex-end">
            {readOnly ? <Button variant="default" onClick={onClose}>{t('common.close')}</Button> : (
              <>
                <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
                <Button type="submit" loading={busy}>{t('common.save')}</Button>
              </>
            )}
          </Group>
        </Stack></Fieldset>
      </form>
    </Modal>
  );
}

// --- Credentials

interface FieldDraft { key: number; field: string; value: string; stored: boolean; label?: string }
let fieldKey = 0;
const fieldName = /^[A-Za-z0-9_]{1,64}$/;

export function CredentialsModal({ api, saved, index, preset, onClose, onSaved, onConflict, onSessionLost }: {
  api: ApiClient; saved?: SavedObject<PfbCredentials>; index: number; onClose(): void; onSaved(credentials: SavedObject<PfbCredentials>): void; onConflict(): void; onSessionLost(): void;
  // New credentials of a provider of the catalog: its name for them, and the fields it asks for, each with its label.
  preset?: { name: string; description: string; fields: Array<{ field: string; label: string }> };
}) {
  const stored = saved?.value.secrets ?? {};
  const [name, setName] = useState(saved?.value.name ?? preset?.name ?? '');
  const [description, setDescription] = useState(saved?.value.description ?? preset?.description ?? '');
  const [fields, setFields] = useState<FieldDraft[]>(() => {
    if (preset && !saved) return preset.fields.map((f) => ({ key: ++fieldKey, field: f.field, value: '', stored: false, label: f.label }));
    // A field whose value was not restored is still stored: it is kept until it is replaced or removed.
    const kept = Object.keys(stored).sort().map((field) => ({ key: ++fieldKey, field, value: '', stored: Boolean(stored[field]) }));
    return kept.length > 0 ? kept : [{ key: ++fieldKey, field: 'key', value: '', stored: false }];
  });
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const [focusTick, setFocusTick] = useState(0);
  useFocusRefused(formRef, focusTick);
  const change = (key: number, value: Partial<FieldDraft>) => setFields((all) => all.map((f) => (f.key === key ? { ...f, ...value } : f)));

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const found = new Map<string, string>();
    if (!name.trim()) found.set('name', t('pfb.credentials.check.name'));
    if (fields.length === 0) found.set('secrets', t('pfb.credentials.check.none'));
    const seen = new Set<string>();
    for (const f of fields) {
      if (!fieldName.test(f.field)) found.set(`secrets/${f.key}/field`, t('pfb.credentials.check.field'));
      else if (seen.has(f.field)) found.set(`secrets/${f.key}/field`, t('pfb.credentials.check.twice'));
      seen.add(f.field);
      if (!f.stored && !f.value.trim()) found.set(`secrets/${f.key}/value`, t('pfb.credentials.check.value'));
    }
    if (found.size > 0) { setErrors(found); setFailure(''); setFocusTick((n) => n + 1); return; }
    // fromEntries makes each name its own key, __proto__ too.
    const secrets: PfbCredentialsWrite['secrets'] = Object.fromEntries(fields.flatMap((f) => {
      const write = secretPayload(f.value, f.stored ? stored[f.field] : undefined, 'pfb_credential');
      return write ? [[f.field, write]] : [];
    }));
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      const result = await api.savePfbCredentials({ name: name.trim(), ...(description.trim() ? { description } : {}), secrets }, saved);
      onSaved(result);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      if (error instanceof ApiError && (error.status === 412 || error.status === 404)) onConflict();
      const byField = new Map(fields.map((f) => [f.field, f.key]));
      const refused = pfbErrors(error, 'credentials', index, /^(name|description|secrets(?:\/[A-Za-z0-9_]+)?)(?:\/|$)/);
      const mapped = new Map<string, string>();
      for (const [k, v] of refused) {
        const field = k.startsWith('secrets/') ? byField.get(k.slice('secrets/'.length)) : undefined;
        mapped.set(field !== undefined ? `secrets/${field}/value` : k, v);
      }
      setErrors(mapped);
      setFailure(saveFailure(error, mapped, t('pfb.credentials.whatOne')));
      setFocusTick((n) => n + 1);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal opened onClose={() => { if (!busy) onClose(); }} title={saved ? t('common.editNamed', { name: saved.value.name }) : t('pfb.credentials.add')} size="lg" centered lockScroll={false}
      closeOnClickOutside={!busy} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <form ref={formRef} onSubmit={(e) => void submit(e)} noValidate>
        <Fieldset variant="unstyled" disabled={busy}><Stack>
          {failure && <Alert color="red" role="alert" title={t('pfb.credentials.notSaved')}>{failure}</Alert>}
          <Text size="sm" c="dimmed">{t(saved ? 'pfb.credentials.introEdit' : 'pfb.credentials.intro')}</Text>
          {preset && !saved && <Text size="sm" c="dimmed">{t('pfb.credentials.presetIntro', { provider: preset.description, name: preset.name })}</Text>}
          <TextInput data-autofocus={!preset || Boolean(saved) || undefined} label={t('common.name')} required maxLength={128} value={name} error={errors.get('name')} onChange={(e) => setName(e.currentTarget.value)} />
          <TextInput label={t('common.description')} maxLength={4096} value={description} error={errors.get('description')} onChange={(e) => setDescription(e.currentTarget.value)} />
          <Stack gap="xs">
            <Group justify="space-between">
              <Text size="sm" fw={500}>{t('pfb.credentials.fields')}</Text>
              <Button size="compact-xs" variant="light" disabled={fields.length >= 16} onClick={() => setFields((all) => [...all, { key: ++fieldKey, field: '', value: '', stored: false }])}>{t('pfb.credentials.addField')}</Button>
            </Group>
            <Text size="xs" c="dimmed">{t('pfb.credentials.fieldsHelp', { example: '{field}' })}</Text>
            {fields.map((f, i) => (
              <Group key={f.key} align="flex-start" gap="xs" wrap="wrap">
                <TextInput className="grow" classNames={mono} aria-label={t('pfb.credentials.fieldName', { number: i + 1 })} placeholder={t('pfb.credentials.fieldPlaceholder')}
                  readOnly={f.stored} value={f.field} error={errors.get(`secrets/${f.key}/field`)} onChange={(e) => change(f.key, { field: e.currentTarget.value })} />
                <PasswordInput data-autofocus={(preset && !saved && i === 0) || undefined} className="grow" autoComplete="new-password" aria-label={f.label ? t('pfb.credentials.fieldValueNamed', { label: f.label }) : t('pfb.credentials.fieldValue', { number: i + 1 })}
                  placeholder={f.stored ? t('pfb.secret.keep') : f.label || t('pfb.credentials.valuePlaceholder')} value={f.value} error={errors.get(`secrets/${f.key}/value`)} aria-invalid={errors.has(`secrets/${f.key}/value`) || undefined}
                  onChange={(e) => change(f.key, { value: e.currentTarget.value })} />
                <Button size="compact-xs" variant="subtle" color="red" mt={6} aria-label={t('pfb.credentials.removeField', { number: i + 1 })}
                  onClick={() => setFields((all) => all.filter((x) => x.key !== f.key))}>{t('common.remove')}</Button>
              </Group>
            ))}
            {errors.get('secrets') && <Text size="xs" className="error-text" role="alert">{errors.get('secrets')}</Text>}
          </Stack>
          <Group justify="flex-end">
            <Button variant="default" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
            <Button type="submit" loading={busy}>{t('common.save')}</Button>
          </Group>
        </Stack></Fieldset>
      </form>
    </Modal>
  );
}

// --- The scripts of IP › General, and the credentials of Feeds › Credentials

interface SectionProps<T> {
  api: ApiClient;
  items: Array<SavedObject<T>>;
  feeds: Array<SavedObject<PfbFeed>>;
  canWrite: boolean;
  onChanged(): void;
  onSessionLost(): void;
}

function useDelete(onChanged: () => void, onSessionLost: () => void) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function remove(send: () => Promise<unknown>, what: string) {
    setBusy(true);
    setError('');
    try {
      await send();
      onChanged();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 401) { onSessionLost(); return; }
      setError(saveFailure(requestError, new Map(), what));
      onChanged();
    } finally {
      setBusy(false);
    }
  }
  return { error, setError, busy, remove };
}

// DeleteModal asks before a deletion, or with kept says why there is none.
export function DeleteModal({ name, busy, title, kept, onCancel, onConfirm }: { name?: string; busy: boolean; title: string; kept?: string; onCancel(): void; onConfirm(): void }) {
  return (
    <Modal opened={name !== undefined} onClose={() => { if (!busy) onCancel(); }} title={title} centered lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close'), disabled: busy }}>
      <Stack>
        <Text>{kept ?? t('pfb.delete.confirm', { name: name ?? '' })}</Text>
        <Group justify="flex-end">
          <Button variant="default" disabled={busy} onClick={onCancel}>{t(kept ? 'common.close' : 'common.cancel')}</Button>
          {!kept && <Button color="red" loading={busy} onClick={onConfirm}>{title}</Button>}
        </Group>
      </Stack>
    </Modal>
  );
}

// A feed is named with its family, as names repeat across families.
const feedNames = (feeds: Array<SavedObject<PfbFeed>>, uses: (f: PfbFeed) => boolean) => feeds.map((f) => f.value).filter(uses).map((f) => t('pfb.scripts.usedBy.feed', { feed: f.name, family: familyName[f.family] ?? '' }));

// UsedBy names the feeds that use a script or credentials.
function UsedBy({ names }: { names: string[] }) {
  return names.length > 0 ? <Group gap={4}>{names.map((n, i) => <Badge key={`${n}-${i}`} variant="default" tt="none">{n}</Badge>)}</Group> : <Text size="sm" c="dimmed">{t('pfb.scripts.unused')}</Text>;
}

export function ScriptsSection({ api, items, feeds, canWrite, onChanged, onSessionLost }: SectionProps<PfbScript>) {
  const [editing, setEditing] = useState<SavedObject<PfbScript> | 'new'>();
  const [deleting, setDeleting] = useState<SavedObject<PfbScript>>();
  const { error, setError, busy, remove } = useDelete(onChanged, onSessionLost);
  const usedBy = (item?: SavedObject<PfbScript>) => feedNames(feeds, (f) => f.script !== undefined && f.script === item?.value.id);
  return (
    <Stack gap="xs" component="section" aria-labelledby="pfb-scripts">
      <Group justify="space-between" align="flex-end">
        <Title order={3} size="h5" id="pfb-scripts">{t('pfb.scripts.title')}</Title>
        {canWrite && <Button size="xs" variant="default" disabled={items.length >= 32} onClick={() => setEditing('new')}>{t('pfb.script.add')}</Button>}
      </Group>
      <Text size="sm" c="dimmed">{t('pfb.scripts.intro')}</Text>
      {error && <Alert color="red" role="alert" title={t('pfb.delete.failed')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
      {items.length === 0 ? <Text size="sm" c="dimmed">{t('pfb.scripts.none')}</Text> : (
        <ScrollArea>
          <Table className="data-table compact" verticalSpacing="xs" aria-label={t('pfb.scripts.title')}>
            <Table.Thead><Table.Tr><Table.Th>{t('pfb.script.name')}</Table.Th><Table.Th>{t('pfb.scripts.usedBy')}</Table.Th><Table.Th>{t('common.actions')}</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {items.map((item) => {
                const used = usedBy(item);
                return (
                  <Table.Tr key={item.value.id}>
                    <Table.Td data-label={t('pfb.script.name')}><Text size="sm" ff="monospace">{item.value.name}</Text>{item.value.description && <Text size="xs" c="dimmed">{item.value.description}</Text>}</Table.Td>
                    <Table.Td className="labelled" data-label={t('pfb.scripts.usedBy')}><UsedBy names={used} /></Table.Td>
                    <Table.Td className="row-actions">
                      {canWrite ? (
                        <Group gap="xs" wrap="nowrap">
                          <Button size="compact-xs" variant="default" aria-label={t('common.editNamed', { name: item.value.name })} onClick={() => setEditing(item)}>{t('common.edit')}</Button>
                          <Button size="compact-xs" variant="subtle" color="red"
                            aria-label={t('common.deleteNamed', { name: item.value.name })} onClick={() => setDeleting(item)}>{t('common.delete')}</Button>
                        </Group>
                      ) : <Button size="compact-xs" variant="default" aria-label={t('pfb.scripts.view', { name: item.value.name })} onClick={() => setEditing(item)}>{t('common.view')}</Button>}
                    </Table.Td>
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      )}
      {editing && (
        <ScriptModal api={api} readOnly={!canWrite} saved={editing === 'new' ? undefined : editing} index={editing === 'new' ? items.length : items.findIndex((i) => i.value.id === editing.value.id)}
          onClose={() => setEditing(undefined)} onConflict={onChanged} onSessionLost={onSessionLost} onSaved={() => { setEditing(undefined); onChanged(); }} />
      )}
      <DeleteModal name={deleting?.value.name} busy={busy} title={t('pfb.script.delete')} kept={usedBy(deleting).length > 0 ? t('pfb.scripts.inUse', { feeds: usedBy(deleting).join(', ') }) : undefined} onCancel={() => setDeleting(undefined)}
        onConfirm={() => { const d = deleting!; void remove(() => api.deletePfbScript(d.value.id, d.version), t('pfb.script.what')).then(() => setDeleting(undefined)); }} />
    </Stack>
  );
}

export function CredentialsSection({ api, items, feeds, canWrite, onChanged, onSessionLost }: SectionProps<PfbCredentials>) {
  const [editing, setEditing] = useState<SavedObject<PfbCredentials> | 'new'>();
  const [deleting, setDeleting] = useState<SavedObject<PfbCredentials>>();
  const { error, setError, busy, remove } = useDelete(onChanged, onSessionLost);
  const usedBy = (item?: SavedObject<PfbCredentials>) => feedNames(feeds, (f) => f.credential !== undefined && f.credential === item?.value.id);
  return (
    <Stack gap="xs" component="section" aria-labelledby="pfb-credentials">
      <Group justify="space-between" align="flex-end">
        <Title order={3} size="h5" id="pfb-credentials">{t('pfb.credentials.title')}</Title>
        {canWrite && <Button size="xs" variant="default" onClick={() => setEditing('new')}>{t('pfb.credentials.add')}</Button>}
      </Group>
      <Text size="sm" c="dimmed">{t('pfb.credentials.sectionIntro')}</Text>
      {error && <Alert color="red" role="alert" title={t('pfb.delete.failed')} withCloseButton closeButtonLabel={t('common.dismissError')} onClose={() => setError('')}>{error}</Alert>}
      {items.length === 0 ? <Text size="sm" c="dimmed">{t('pfb.credentials.none')}</Text> : (
        <ScrollArea>
          <Table className="data-table compact" verticalSpacing="xs" aria-label={t('pfb.credentials.title')}>
            <Table.Thead><Table.Tr><Table.Th>{t('common.name')}</Table.Th><Table.Th>{t('pfb.credentials.fields')}</Table.Th><Table.Th>{t('pfb.scripts.usedBy')}</Table.Th>{canWrite && <Table.Th>{t('common.actions')}</Table.Th>}</Table.Tr></Table.Thead>
            <Table.Tbody>
              {items.map((item) => {
                const used = usedBy(item);
                const secrets = Object.entries(item.value.secrets ?? {});
                return (
                  <Table.Tr key={item.value.id}>
                    <Table.Td data-label={t('common.name')}><Text size="sm" fw={600}>{item.value.name}</Text>{item.value.description && <Text size="xs" c="dimmed">{item.value.description}</Text>}</Table.Td>
                    <Table.Td className="labelled" data-label={t('pfb.credentials.fields')}>
                      <Group gap={4}>{secrets.map(([field, view]) => <Badge key={field} variant="light" color={view?.isSet ? 'gray' : 'orange'} tt="none" ff="monospace">{view?.isSet ? field : t('pfb.credentials.unresolved', { field })}</Badge>)}</Group>
                    </Table.Td>
                    <Table.Td className="labelled" data-label={t('pfb.scripts.usedBy')}><UsedBy names={used} /></Table.Td>
                    {canWrite && (
                      <Table.Td className="row-actions">
                        <Group gap="xs" wrap="nowrap">
                          <Button size="compact-xs" variant="default" aria-label={t('common.editNamed', { name: item.value.name })} onClick={() => setEditing(item)}>{t('common.edit')}</Button>
                          <Button size="compact-xs" variant="subtle" color="red"
                            aria-label={t('common.deleteNamed', { name: item.value.name })} onClick={() => setDeleting(item)}>{t('common.delete')}</Button>
                        </Group>
                      </Table.Td>
                    )}
                  </Table.Tr>
                );
              })}
            </Table.Tbody>
          </Table>
        </ScrollArea>
      )}
      {editing && (
        <CredentialsModal api={api} saved={editing === 'new' ? undefined : editing} index={editing === 'new' ? items.length : items.findIndex((i) => i.value.id === editing.value.id)}
          onClose={() => setEditing(undefined)} onConflict={onChanged} onSessionLost={onSessionLost} onSaved={() => { setEditing(undefined); onChanged(); }} />
      )}
      <DeleteModal name={deleting?.value.name} busy={busy} title={t('pfb.credentials.delete')} kept={usedBy(deleting).length > 0 ? t('pfb.credentials.inUse', { feeds: usedBy(deleting).join(', ') }) : undefined} onCancel={() => setDeleting(undefined)}
        onConfirm={() => { const d = deleting!; void remove(() => api.deletePfbCredentials(d.value.id, d.version), t('pfb.credentials.whatOne')).then(() => setDeleting(undefined)); }} />
    </Stack>
  );
}
