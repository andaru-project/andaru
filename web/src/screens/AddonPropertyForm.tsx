import {
  Accordion,
  Alert,
  Badge,
  Checkbox,
  MultiSelect,
  NumberInput,
  PasswordInput,
  Select,
  Stack,
  Switch,
  Tabs,
  Text,
  Textarea,
  TextInput,
  VisuallyHidden,
  type ComboboxData,
} from '@mantine/core';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { AddonMarkdown } from '../addonMarkdown';
import { followRenamedRows, hasErrorWithin, propertyVisible, referencedList, referenceOptions, isNewErrors, type AddonPropertyDraft, type AddonRowDraft, type AddonRowSecret } from '../addons';
import { t } from '../i18n';
import type { AddonDeprecated, AddonEnumOption, AddonPage, AddonProperty, PKICA, PKICertificate, Zone } from '../types';
import { trustableCertificates } from '../x509';
import { AddonObjectList } from './AddonObjectList';
import { CertificateSelect } from './CertificateSelect';

const formatPlaceholders: Record<string, string> = {
  hostname: 'service.example.lan',
  cidr: '192.168.10.0/24',
  ipv4: '192.0.2.10',
  ipv6: '2001:db8::10',
  uri: 'https://example.com',
  date: '2026-11-27',
  'date-time': '2026-11-27T12:00:00Z',
};

// An enum with more options than this, or with grouped options, is a searchable select.
const longEnum = 10;

const generalPage = '#general';

// AddonFormContext is what every level of the form shares: rows in dialogs reach the settings' own lists through
// root, for their references.
export interface AddonFormContext {
  zones: Zone[];
  certificates: PKICertificate[];
  // cas are the root CAs a trust reference may name, besides the certificates.
  cas: PKICA[];
  // canManageCertificates says whether a certificate field's link offers to manage the certificates or to view them.
  canManageCertificates: boolean;
  readOnly: boolean;
  // requireRequired marks required settings as such; a disabled add-on may lack them.
  requireRequired: boolean;
  // errors are keyed by JSON Pointer within the settings ('/backends/2/servers/0/port'); '' is the form's own.
  errors: Map<string, string>;
  // updateErrors changes the errors from their latest value. A row drawer holds its own copy until Done.
  updateErrors(update: (errors: Map<string, string>) => Map<string, string>): void;
  root: { properties: AddonProperty[]; values: Record<string, unknown> };
}

interface AddonPropertyFormProps {
  properties: AddonProperty[];
  pages?: AddonPage[];
  draft: AddonPropertyDraft;
  zones: Zone[];
  certificates?: PKICertificate[];
  cas?: PKICA[];
  canManageCertificates?: boolean;
  readOnly: boolean;
  // requireRequired is false for a disabled add-on, which may lack its required settings; true when left out.
  requireRequired?: boolean;
  errors: Map<string, string>;
  onChange(next: AddonPropertyDraft): void;
  onErrors?(update: (errors: Map<string, string>) => Map<string, string>): void;
}

export function AddonPropertyForm({ properties, pages, draft, zones, certificates = [], cas = [], canManageCertificates = false, readOnly, requireRequired = true, errors, onChange, onErrors }: AddonPropertyFormProps) {
  const context: AddonFormContext = {
    zones,
    certificates,
    cas: trustableCertificates(cas),
    canManageCertificates,
    readOnly,
    requireRequired,
    errors,
    updateErrors: (update) => onErrors?.(update),
    root: { properties, values: draft.values },
  };
  // A row's new key reaches every reference to it in the same draft, or the save would refuse each one.
  const change = (next: AddonPropertyDraft) => onChange({ ...next, values: followRenamedRows(properties, draft.values, next.values) });
  return <AddonFields properties={properties} pages={pages} draft={draft} path="" context={context} onChange={change} />;
}

function Deprecation({ deprecated }: { deprecated: AddonDeprecated }) {
  if (!deprecated.note && !deprecated.replacement) return null;
  return (
    <Stack gap={0}>
      {deprecated.note && <AddonMarkdown source={deprecated.note} />}
      {deprecated.replacement && (
        <AddonMarkdown source={t('addons.deprecated.useInstead', { replacement: deprecated.replacement })} />
      )}
    </Stack>
  );
}

function DeprecatedBadge() {
  return <Badge size="xs" color="orange" variant="light" ml={6} className="plain-badge">{t('addons.deprecated')}</Badge>;
}

// enumData lists the options, deprecated ones last, grouped by group when any option has one.
function enumData(options: AddonEnumOption[]): ComboboxData {
  const ordered = [...options.filter((o) => !o.deprecated), ...options.filter((o) => o.deprecated)];
  const item = (o: AddonEnumOption) => ({ value: o.value, label: o.deprecated ? t('addons.form.option.deprecated', { option: o.title || o.value }) : o.title || o.value });
  const groups = [...new Set(ordered.flatMap((o) => (o.group ? [o.group] : [])))];
  return [
    ...ordered.filter((o) => !o.group).map(item),
    ...groups.map((group) => ({ group, items: ordered.filter((o) => o.group === group).map(item) })),
  ];
}

// OptionNote is the help under a chosen option: its description, and what replaces it when it is deprecated. The
// select already says "(deprecated)", so the option is named again only beside a description.
function OptionNote({ option }: { option: AddonEnumOption }) {
  if (!option.description && !option.deprecated) return null;
  return (
    <div className="addon-option-note">
      {option.description && <Text size="xs" fw={600}>{option.title || option.value}</Text>}
      {option.description && <AddonMarkdown source={option.description} />}
      {option.deprecated && <Deprecation deprecated={option.deprecated} />}
    </div>
  );
}

interface AddonFieldsProps {
  properties: AddonProperty[];
  pages?: AddonPage[];
  draft: AddonPropertyDraft;
  path: string;
  context: AddonFormContext;
  onChange(next: AddonPropertyDraft): void;
}

// AddonFields edits one object: the settings at path '', or a row of a list at its JSON Pointer.
export function AddonFields({ properties, pages, draft, path, context, onChange }: AddonFieldsProps) {
  const { zones, certificates, cas, canManageCertificates, readOnly, requireRequired, errors } = context;
  const formRef = useRef<HTMLDivElement>(null);
  const zoneOptions = zones.map((z) => ({ value: z.id, label: z.name }));

  const onPage = new Set((pages ?? []).flatMap((p) => p.properties));
  const general = properties.filter((p) => !onPage.has(p.name));
  const tabs = pages && pages.length > 0
    ? [
        ...(general.length > 0 ? [{ name: generalPage, title: t('addons.form.general'), description: undefined, properties: general }] : []),
        ...pages.map((page) => ({ ...page, properties: page.properties.flatMap((name) => properties.filter((p) => p.name === name)) })),
      ]
    : undefined;
  const sections = tabs ?? [{ name: '', properties }];
  const failedSections = sections.filter((t) => t.properties.some((p) => hasErrorWithin(errors, `${path}/${p.name}`))).map((t) => t.name);
  // advancedFailed lists the sections whose Advanced part holds an error: those open by themselves.
  const advancedFailed = (errs: Map<string, string>) => Object.fromEntries(sections
    .filter((t) => t.properties.some((p) => p.advanced && hasErrorWithin(errs, `${path}/${p.name}`)))
    .map((t) => [t.name, true]));
  const [tab, setTab] = useState(tabs?.[0]?.name ?? '');
  const [advancedOpen, setAdvancedOpen] = useState<Record<string, boolean>>(() => advancedFailed(errors));

  // A refused save opens the first tab with an error and puts the focus on the first field or row it names. Errors
  // that only followed rows as they moved move nothing.
  const [seenErrors, setSeenErrors] = useState(errors);
  const [focusRequest, setFocusRequest] = useState(0);
  if (seenErrors !== errors) {
    setSeenErrors(errors);
    if (isNewErrors(errors)) {
      if (tabs && failedSections[0] !== undefined) setTab(failedSections[0]);
      setAdvancedOpen((prev) => ({ ...prev, ...advancedFailed(errors) }));
      setFocusRequest((n) => n + 1);
    }
  }
  useEffect(() => {
    if (errors.size === 0) return;
    const scope = tabs && failedSections[0] !== undefined ? `[data-page="${failedSections[0]}"] ` : '';
    const target = formRef.current?.querySelector<HTMLElement>(`${scope}[aria-invalid="true"], ${scope}[data-error-row] [data-error-edit]`);
    // In a row's drawer, the drawer's focus trap moves the focus after this, to the element marked data-autofocus.
    target?.setAttribute('data-autofocus', '');
    target?.focus();
    // Only new errors move the focus, not a later edit.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusRequest]);

  function setValue(name: string, value: unknown) {
    onChange({
      ...draft,
      values: { ...draft.values, [name]: value },
    });
  }

  // A row's secret is its value; the settings' own are in the draft's secret maps.
  const inRow = path !== '';

  function setSecretInput(name: string, value: string) {
    if (inRow) {
      const secret = draft.values[name] as AddonRowSecret | undefined;
      if (secret) setValue(name, { ...secret, input: value, removed: false });
      return;
    }
    onChange({
      ...draft,
      secretInputs: { ...draft.secretInputs, [name]: value },
      secretRemovals: { ...draft.secretRemovals, [name]: false },
    });
  }

  function setSecretRemoved(name: string, removed: boolean) {
    if (inRow) {
      const secret = draft.values[name] as AddonRowSecret | undefined;
      if (secret) setValue(name, { ...secret, input: removed ? '' : secret.input, removed });
      return;
    }
    onChange({
      ...draft,
      secretRemovals: { ...draft.secretRemovals, [name]: removed },
      secretInputs: removed ? { ...draft.secretInputs, [name]: '' } : draft.secretInputs,
    });
  }

  function renderControl(prop: AddonProperty): ReactNode {
    const plainTitle = prop.title || prop.name;
    const title = prop.deprecated ? <>{plainTitle}<DeprecatedBadge /></> : plainTitle;
    const descriptionId = prop.description || prop.deprecated ? `addon-prop-desc${path.replaceAll('/', '-')}-${prop.name}` : undefined;
    const descriptionNode = prop.description || prop.deprecated ? (
      <>
        {prop.description && <AddonMarkdown source={prop.description} className="addon-property-description" />}
        {prop.deprecated && <Deprecation deprecated={prop.deprecated} />}
      </>
    ) : undefined;
    const descriptionProps = descriptionId ? { component: 'div' as const, id: descriptionId } : undefined;
    const at = `${path}/${prop.name}`;
    // The engine names an item of a field too (/tags/1, /key/secret): those show on the field. A list's rows show
    // their own errors.
    const fieldError = prop.type === 'object-list'
      ? errors.get(at)
      : [...errors].filter(([key]) => key === at || key.startsWith(`${at}/`)).map(([, message]) => message).join(' ') || undefined;
    const value = draft.values[prop.name];
    const text = typeof value === 'string' ? value : '';
    const chosen = text || null;

    switch (prop.type) {
      case 'boolean':
        return (
          <>
            <Switch
              label={title}
              checked={Boolean(draft.values[prop.name])}
              disabled={readOnly}
              aria-describedby={descriptionId}
              error={fieldError}
              onChange={(event) => setValue(prop.name, event.currentTarget.checked)}
            />
            {descriptionNode && <div id={descriptionId}>{descriptionNode}</div>}
          </>
        );

      case 'integer': {
        const raw = draft.values[prop.name];
        const inputVal = typeof raw === 'number' && Number.isFinite(raw)
          ? raw
          : typeof raw === 'string'
            ? raw
            : '';
        return (
          <NumberInput
            label={title}
            description={descriptionNode}
            descriptionProps={descriptionProps}
            required={prop.required && requireRequired}
            disabled={readOnly}
            allowDecimal={false}
            min={prop.minimum}
            max={prop.maximum}
            value={inputVal}
            error={fieldError}
            onChange={(val) => setValue(prop.name, val)}
          />
        );
      }

      case 'string-list':
        return (
          <Textarea
            label={title}
            description={descriptionNode}
            descriptionProps={descriptionProps}
            required={prop.required && requireRequired}
            disabled={readOnly}
            autosize
            minRows={2}
            maxRows={8}
            placeholder={t('addons.form.stringList.placeholder')}
            value={text}
            error={fieldError}
            onChange={(event) => setValue(prop.name, event.currentTarget.value)}
          />
        );

      case 'text':
        return (
          <Textarea
            label={title}
            description={descriptionNode}
            descriptionProps={descriptionProps}
            required={prop.required && requireRequired}
            disabled={readOnly}
            autosize
            minRows={4}
            maxRows={16}
            maxLength={prop.maxLength}
            spellCheck={false}
            classNames={{ input: 'addon-text' }}
            value={text}
            error={fieldError}
            onChange={(event) => setValue(prop.name, event.currentTarget.value)}
          />
        );

      case 'enum': {
        const options = prop.options ?? [];
        const selectData = enumData(options);
        const searchable = options.length > longEnum || options.some((o) => o.group);
        const renderOption = searchable
          ? ({ option }: { option: { value: string; label: string } }) => {
              const description = options.find((o) => o.value === option.value)?.description;
              return (
                <div>
                  <Text size="sm">{option.label}</Text>
                  {description && <Text size="xs" c="dimmed" component="div"><AddonMarkdown source={description} /></Text>}
                </div>
              );
            }
          : undefined;
        const current = Array.isArray(draft.values[prop.name])
          ? (draft.values[prop.name] as string[])
          : [];
        if (prop.maxItems === 1) {
          const selectedVal = current[0] ?? null;
          const selectedOpt = options.find((opt) => opt.value === selectedVal);
          return (
            <Stack gap={4}>
              <Select
                label={title}
                description={descriptionNode}
                descriptionProps={descriptionProps}
                required={prop.required && requireRequired}
                disabled={readOnly}
                data={selectData}
                searchable={searchable}
                renderOption={renderOption}
                value={selectedVal}
                clearable={!prop.required}
                allowDeselect={!prop.required}
                error={fieldError}
                onChange={(val) => setValue(prop.name, val ? [val] : [])}
              />
              {selectedOpt && <OptionNote option={selectedOpt} />}
            </Stack>
          );
        }
        return (
          <Stack gap={4}>
            <MultiSelect
              label={title}
              description={descriptionNode}
              descriptionProps={descriptionProps}
              required={prop.required && requireRequired}
              disabled={readOnly}
              data={selectData}
              searchable={searchable}
              renderOption={renderOption}
              value={current}
              maxValues={prop.maxItems}
              error={fieldError}
              onChange={(vals) => setValue(prop.name, vals)}
            />
            {options.filter((opt) => current.includes(opt.value)).map((opt) => <OptionNote key={opt.value} option={opt} />)}
          </Stack>
        );
      }

      case 'zone-reference':
        return (
          <Select
            label={title}
            description={descriptionNode}
            descriptionProps={descriptionProps}
            required={prop.required && requireRequired}
            disabled={readOnly}
            data={zoneOptions}
            value={chosen}
            clearable={!prop.required}
            allowDeselect={!prop.required}
            placeholder={zoneOptions.length > 0 ? t('addons.form.zone.placeholder') : t('addons.form.zone.none')}
            error={fieldError}
            onChange={(val) => setValue(prop.name, val ?? '')}
          />
        );

      case 'certificate-reference': {
        // A trust reference takes a CA or a self-signed certificate, and does not need the key.
        const trust = prop.format === 'trust';
        const choices = trust ? cas.length + trustableCertificates(certificates).length : certificates.length;
        const placeholder = trust
          ? choices > 0 ? t('addons.form.certificate.trust.placeholder') : t('addons.form.certificate.trust.none')
          : choices > 0 ? t('addons.form.certificate.placeholder') : t('addons.form.certificate.none');
        return (
          <CertificateSelect
            label={title}
            description={trust ? (
              <Stack gap={4}>
                {descriptionNode}
                <Text size="xs" c="dimmed">{t('addons.form.certificate.trust.hint')}</Text>
              </Stack>
            ) : descriptionNode}
            descriptionProps={trust ? { component: 'div', id: descriptionId } : descriptionProps}
            required={prop.required && requireRequired}
            disabled={readOnly}
            canManage={canManageCertificates}
            certificates={certificates}
            cas={trust ? cas : undefined}
            needsKey={!trust}
            value={chosen ?? ''}
            clearable={!prop.required}
            allowDeselect={!prop.required}
            placeholder={placeholder}
            error={fieldError}
            onChange={(id) => setValue(prop.name, id)}
          />
        );
      }

      case 'reference': {
        const keys = referenceOptions(prop, context.root.properties, context.root.values);
        const selected = chosen;
        const options = keys.map((key) => ({ value: key, label: key }));
        if (selected && !keys.includes(selected)) options.push({ value: selected, label: t('addons.form.missing', { value: selected }) });
        const listTitle = referencedList(prop, context.root.properties)?.title ?? '';
        return (
          <Select
            label={title}
            description={descriptionNode}
            descriptionProps={descriptionProps}
            required={prop.required && requireRequired}
            disabled={readOnly}
            searchable={options.length > longEnum}
            data={options}
            value={selected}
            clearable={!prop.required}
            allowDeselect={!prop.required}
            placeholder={options.length === 0 && listTitle ? t('addons.form.reference.empty', { list: listTitle }) : undefined}
            error={fieldError}
            onChange={(val) => setValue(prop.name, val ?? '')}
          />
        );
      }

      case 'object-list':
        return (
          <AddonObjectList
            prop={prop}
            title={title}
            description={descriptionNode}
            rows={Array.isArray(draft.values[prop.name]) ? (draft.values[prop.name] as AddonRowDraft[]) : []}
            path={at}
            context={context}
            onRows={(rows) => setValue(prop.name, rows)}
          />
        );

      case 'secret-reference': {
        // Own keys only: a setting may be named like an object's built-in.
        const own = <T,>(map: Record<string, T>) => (Object.hasOwn(map, prop.name) ? map[prop.name] : undefined);
        const rowSecret = draft.values[prop.name] as AddonRowSecret | undefined;
        const { existing, removed, typed } = inRow
          ? { existing: rowSecret?.existing, removed: Boolean(rowSecret?.removed), typed: rowSecret?.input ?? '' }
          : { existing: own(draft.existingSecrets), removed: Boolean(own(draft.secretRemovals)), typed: own(draft.secretInputs) ?? '' };
        // A row's secret is named by the form, so its hints do not show the name.
        const statusHint = typed !== ''
          ? t('addons.form.secret.entered')
          : existing
            ? existing.unresolved
              ? inRow ? t('addons.form.secret.row.unresolved') : t('addons.form.secret.unresolved', { secret: existing.secret })
              : inRow ? t('addons.form.secret.row.stored') : t('addons.form.secret.stored', { secret: existing.secret })
            : t('addons.form.secret.writeOnly');
        return (
          <Stack gap={6}>
            {existing?.unresolved && !removed && typed === '' && (
              <Alert color="orange" role="status" title={t('addons.form.secret.unresolved.title')}>
                {t('addons.form.secret.unresolved.body')}
              </Alert>
            )}
            <PasswordInput
              label={title}
              description={
                <Stack gap={4}>
                  <Text size="xs" c="dimmed">{statusHint}</Text>
                  {descriptionNode}
                </Stack>
              }
              descriptionProps={{ component: 'div', id: descriptionId }}
              required={prop.required && requireRequired && !existing}
              disabled={readOnly || removed}
              placeholder={existing && !existing.unresolved ? t('addons.form.secret.keep.placeholder') : t('addons.form.secret.placeholder')}
              autoComplete="new-password"
              visibilityToggleFocusable
              visibilityToggleButtonProps={{ 'aria-label': t('addons.form.secret.toggle', { title: plainTitle }) }}
              value={typed}
              error={fieldError}
              onChange={(event) => setSecretInput(prop.name, event.currentTarget.value)}
            />
            {existing && !prop.required && !readOnly && (
              <Checkbox
                label={t('addons.form.secret.remove', { title: plainTitle.toLowerCase() })}
                checked={removed}
                onChange={(event) => setSecretRemoved(prop.name, event.currentTarget.checked)}
              />
            )}
          </Stack>
        );
      }

      case 'string':
      default:
        return (
          <TextInput
            label={title}
            description={descriptionNode}
            descriptionProps={descriptionProps}
            required={prop.required && requireRequired}
            disabled={readOnly}
            placeholder={prop.format ? formatPlaceholders[prop.format] : undefined}
            value={text}
            error={fieldError}
            onChange={(event) => setValue(prop.name, event.currentTarget.value)}
          />
        );
    }
  }

  // fields lists the shown properties of one tab (or of the whole object), the advanced ones in a collapsed section
  // that opens by itself when one of them has an error.
  function fields(list: AddonProperty[], section: string): ReactNode {
    const shown = list.filter((prop) => propertyVisible(prop, draft.values));
    const advanced = shown.filter((prop) => prop.advanced);
    const item = (prop: AddonProperty) => (
      <div key={prop.name} className="addon-property-field">
        {renderControl(prop)}
      </div>
    );
    return (
      <Stack gap="md">
        {shown.filter((prop) => !prop.advanced).map(item)}
        {advanced.length > 0 && (
          <Accordion
            variant="contained"
            value={advancedOpen[section] ? 'advanced' : null}
            onChange={(value) => setAdvancedOpen((prev) => ({ ...prev, [section]: value === 'advanced' }))}
          >
            <Accordion.Item value="advanced">
              <Accordion.Control>{t('addons.form.advanced')}</Accordion.Control>
              <Accordion.Panel>
                <Stack gap="md">{advanced.map(item)}</Stack>
              </Accordion.Panel>
            </Accordion.Item>
          </Accordion>
        )}
      </Stack>
    );
  }

  if (!tabs) return <div ref={formRef}>{fields(properties, '')}</div>;
  const activeTab = tabs.some((t) => t.name === tab) ? tab : tabs[0].name;

  return (
    <div ref={formRef}>
      <Tabs className="addon-settings-tabs" value={activeTab} onChange={(value) => value && setTab(value)}>
        <Tabs.List>
          {tabs.map((page) => {
            const failed = failedSections.includes(page.name);
            return (
              <Tabs.Tab
                key={page.name}
                value={page.name}
                data-error={failed || undefined}
                color={failed ? 'red' : undefined}
                rightSection={failed ? <><span className="addon-error-dot" aria-hidden="true" /><VisuallyHidden>{t('addons.form.tab.hasErrors')}</VisuallyHidden></> : undefined}
              >
                {page.title}
              </Tabs.Tab>
            );
          })}
        </Tabs.List>
        {tabs.map((page) => (
          <Tabs.Panel key={page.name} value={page.name} pt="md" data-page={page.name}>
            <Stack gap="md">
              {page.description && <AddonMarkdown source={page.description} />}
              {fields(page.properties, page.name)}
            </Stack>
          </Tabs.Panel>
        ))}
      </Tabs>
    </div>
  );
}
