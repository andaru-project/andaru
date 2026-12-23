import { AccordionChevron, Alert, Button, Checkbox, Collapse, Group, Loader, Stack, Text, TextInput } from '@mantine/core';
import { useCallback, useId, useState } from 'react';
import type { ApiClient } from '../api';
import { t } from '../i18n';
import { continentName, countryGroups, countryName, countryNames } from '../pfbCountries';
import { useResource } from '../useResource';

// CountryPicker chooses countries: whole continents at once, or one by one below a continent or in a search. What is
// chosen are always countries: a continent is only a way to them.
export function CountryPicker({ api, label, value, readOnly, error, onChange, onSessionLost }: {
  api: ApiClient; label: string; value: string[]; readOnly: boolean; error?: string; onChange(codes: string[]): void; onSessionLost(): void;
}) {
  const table = useResource(useCallback(() => (readOnly ? Promise.resolve([]) : api.pfbCountries()), [api, readOnly]), onSessionLost);
  const [search, setSearch] = useState('');
  const [open, setOpen] = useState<string[]>([]);
  const id = useId();
  const chosen = <Text size="sm" c={value.length > 0 ? undefined : 'dimmed'}>{value.length > 0 ? t('pfb.countries.chosen', { count: value.length, names: countryNames(value, readOnly ? Infinity : 8) }) : t('pfb.countries.none')}</Text>;
  if (readOnly) return chosen;
  const set = (codes: string[], on: boolean) => onChange(on ? [...new Set([...value, ...codes])] : value.filter((c) => !codes.includes(c)));
  // A failed read of the table still lets what is chosen be left out.
  const groups = table.data || table.error ? countryGroups(table.data ?? [], value, search) : [];
  const searching = Boolean(search.trim());
  return (
    <Stack gap="xs" role="group" aria-label={label}>
      {chosen}
      {error && <Text size="xs" className="error-text" role="alert">{error}</Text>}
      {table.error && (
        <Alert color="orange" role="alert" title={t('pfb.countries.unavailable')}>
          <Stack gap="xs" align="flex-start">
            {table.error}
            <Button size="xs" variant="default" loading={table.loading} onClick={() => void table.reload()}>{t('pfb.countries.retry')}</Button>
          </Stack>
        </Alert>
      )}
      {table.loading && !table.data && !table.error && <Loader size="xs" aria-label={t('common.loading')} />}
      {(table.data || value.length > 0) && <TextInput type="search" size="sm" aria-label={t('pfb.countries.search')} placeholder={t('pfb.countries.search')} value={search} onChange={(e) => setSearch(e.currentTarget.value)}
        error={Boolean(error)} data-mantine-stop-propagation="true" /* Escape clears the search, and must not close the editor around it. */
        onKeyDown={(e) => { if (e.key === 'Enter') e.preventDefault(); /* not the form's save */ }} />}
      {groups.map(({ continent, codes }) => {
        const key = continent ?? 'other';
        const name = continent ? continentName(continent) : t('pfb.countries.other');
        const on = codes.filter((c) => value.includes(c)).length;
        const shown = searching || open.includes(key);
        return (
          <div key={key}>
            {/* In a search only the matches are there, so nothing takes the whole continent. */}
            {searching ? <Text component="h4" size="sm" fw={600}>{name}</Text> : (
              <Group gap="xs" wrap="nowrap">
                <Checkbox size="md" aria-label={t('pfb.countries.all', { continent: name })} checked={on === codes.length} indeterminate={on > 0 && on < codes.length}
                  onChange={() => set(codes, on < codes.length)} />
                <Button variant="subtle" color="gray" size="compact-sm" px={4} aria-expanded={shown} aria-controls={`${id}-${key}`} leftSection={<AccordionChevron className="nav-chevron" data-open={shown || undefined} aria-hidden />}
                  onClick={() => setOpen((all) => (all.includes(key) ? all.filter((k) => k !== key) : [...all, key]))}>{t('pfb.countries.continent', { continent: name, chosen: on, count: codes.length })}</Button>
              </Group>
            )}
            <Collapse id={`${id}-${key}`} expanded={shown}>
              {shown && <div className="country-grid">{codes.map((code) => <Checkbox key={code} label={countryName(code)} checked={value.includes(code)} onChange={(e) => set([code], e.currentTarget.checked)} />)}</div>}
            </Collapse>
          </div>
        );
      })}
      {searching && groups.length === 0 && (table.data || (table.error && value.length > 0)) && <Text size="sm" c="dimmed">{t('pfb.countries.noMatch')}</Text>}
    </Stack>
  );
}
