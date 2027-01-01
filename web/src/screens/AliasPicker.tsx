import { Loader, MultiSelect, Select, Text, type ComboboxItem, type ComboboxParsedItem, type OptionsFilter } from '@mantine/core';
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { isAliasLiteral, parseAliasLiterals, type LiteralOption } from '../aliasLiteral';
import { ApiClient, ApiError } from '../api';
import { aliasListLabel } from '../dynamicAlias';
import { engineText, t } from '../i18n';
import { isDynamicAddressAlias, type AliasKinds, type AliasSearchItem, type TextSegment } from '../types';

export interface AliasOption {
  value: string;
  label: string;
}

interface AliasSearchBaseProps {
  api: ApiClient;
  aliasType: keyof AliasKinds;
  kind?: string;
  family?: 'ipv4' | 'ipv6';
  excludeGroups?: boolean;
  excludeDynamic?: boolean;
  lists?: boolean;
  excludeRanges?: boolean;
  exclude?: string;
  initialOptions: AliasOption[];
  label: string;
  description?: string;
  placeholder?: string;
  error?: string;
  clearable?: boolean;
  nothingFoundMessage?: string;
  debounceMs?: number;
  onItemsResolved?: (items: AliasSearchItem[]) => void;
  onSessionLost?: () => void;
}

export interface AliasMultiSelectProps extends AliasSearchBaseProps {
  readOnly?: boolean;
  value: string[];
  onChange(value: string[]): void;
}

export interface AliasSelectProps extends AliasSearchBaseProps {
  value: string | null;
  onChange(value: string | null): void;
}

function truncateCodePoints(text: string, maxChars: number): string {
  const chars = Array.from(text);
  return chars.length <= maxChars ? text : chars.slice(0, maxChars).join('');
}

function defaultNothingFound(aliasType: keyof AliasKinds): string {
  return t(`aliases.picker.nothingFound.${aliasType}`);
}

function Highlighted({ segments }: { segments: TextSegment[] }) {
  return (
    <>
      {segments.map((seg, i) => (
        seg.match ? <strong key={i}>{seg.text}</strong> : <span key={i}>{seg.text}</span>
      ))}
    </>
  );
}

// Summary is an alias's summary, highlighted, inside the engine's words around it when it sends any: the {summary}
// placeholder marks where it goes, wherever the language puts it.
function Summary({ item }: { item: AliasSearchItem }) {
  const data = item.summaryHighlights ? <Highlighted segments={item.summaryHighlights} /> : item.summary;
  if (!item.summaryMessage) return data;
  const mark = '\u0000';
  const [before, after] = engineText({ ...item.summaryMessage, params: { ...item.summaryMessage.params, summary: mark } }).split(mark);
  return after === undefined ? before : <>{before}{data}{after}</>;
}

// summaryText is the summary as it reads, to tell whether there is any.
const summaryText = (item: AliasSearchItem) => (item.summaryMessage ? engineText(item.summaryMessage) : item.summary).trim();

// itemLabel is what a found alias is called once chosen.
const itemLabel = (item: AliasSearchItem) => aliasListLabel(item);

function labelForValue(
  aliasType: keyof AliasKinds,
  id: string,
  initialById: Map<string, string>,
  knownLabels: Record<string, string>,
): string {
  return initialById.get(id) ?? knownLabels[id] ?? (isAliasLiteral(aliasType, id) ? id : t('aliases.picker.missing', { id }));
}

function useAliasSearch({
  api,
  aliasType,
  kind,
  family,
  excludeGroups,
  excludeDynamic,
  lists,
  excludeRanges,
  exclude,
  initialOptions,
  selected,
  singleSelected,
  nothingFoundMessage,
  debounceMs = 150,
  onItemsResolved,
  onSessionLost,
}: {
  api: ApiClient;
  aliasType: keyof AliasKinds;
  kind?: string;
  family?: 'ipv4' | 'ipv6';
  excludeGroups?: boolean;
  excludeDynamic?: boolean;
  lists?: boolean;
  excludeRanges?: boolean;
  exclude?: string;
  initialOptions: AliasOption[];
  selected: string[];
  singleSelected?: string;
  nothingFoundMessage: string;
  debounceMs?: number;
  onItemsResolved?: (items: AliasSearchItem[]) => void;
  onSessionLost?: () => void;
}) {
  const scopeKey = `${aliasType}|${kind ?? ''}|${family ?? ''}|${excludeGroups ? '1' : '0'}|${excludeDynamic ? '1' : '0'}|${lists ? '1' : '0'}|${exclude ?? ''}`;
  const resetKey = `${scopeKey}|${singleSelected ?? ''}`;
  const [seenAliasType, setSeenAliasType] = useState(aliasType);
  const [seenResetKey, setSeenResetKey] = useState(resetKey);
  const [knownLabels, setKnownLabels] = useState<Record<string, string>>({});
  const initialById = useMemo(
    () => new Map(initialOptions.map((o) => [o.value, o.label])),
    [initialOptions],
  );
  const singleSelectedLabel = useMemo(() => {
    if (!singleSelected) return undefined;
    return labelForValue(aliasType, singleSelected, initialById, knownLabels);
  }, [aliasType, singleSelected, initialById, knownLabels]);
  const [seenSingleLabel, setSeenSingleLabel] = useState(singleSelectedLabel);
  const [searchValue, setSearchValue] = useState(singleSelectedLabel ?? '');
  const [remote, setRemote] = useState<{ query: string; items: AliasSearchItem[] } | null>(null);
  const [loading, setLoading] = useState(false);
  const [searchError, setSearchError] = useState('');

  const timerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const abortRef = useRef<AbortController | undefined>(undefined);
  const seqRef = useRef(0);
  const mountedRef = useRef(true);
  const dirtyRef = useRef(false);
  const escapeRef = useRef(false);
  const onItemsResolvedRef = useRef(onItemsResolved);
  const onSessionLostRef = useRef(onSessionLost);

  useLayoutEffect(() => {
    onItemsResolvedRef.current = onItemsResolved;
    onSessionLostRef.current = onSessionLost;
  });

  if (aliasType !== seenAliasType) {
    setSeenAliasType(aliasType);
    setKnownLabels({});
  }
  if (resetKey !== seenResetKey) {
    setSeenResetKey(resetKey);
    setSeenSingleLabel(singleSelectedLabel);
    setRemote(null);
    setLoading(false);
    setSearchError('');
    setSearchValue(singleSelectedLabel ?? '');
  } else if (singleSelectedLabel !== seenSingleLabel) {
    setSeenSingleLabel(singleSelectedLabel);
    if (searchValue === (seenSingleLabel ?? '')) {
      setSearchValue(singleSelectedLabel ?? '');
    }
  }

  function cancelPending() {
    clearTimeout(timerRef.current);
    abortRef.current?.abort();
    abortRef.current = undefined;
    seqRef.current += 1;
  }

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      cancelPending();
    };
  }, []);

  useLayoutEffect(() => {
    cancelPending();
  }, [resetKey]);

  function search(q: string, signal?: AbortSignal) {
    return api.searchAliases({ type: aliasType, q, kind, family, excludeGroups, lists, exclude, limit: 20 }, signal);
  }

  function rememberLabels(items: AliasSearchItem[]) {
    if (items.length === 0) return;
    setKnownLabels((prev) => {
      let changed = false;
      const next = { ...prev };
      for (const item of items) {
        const label = itemLabel(item);
        if (next[item.id] !== label) {
          next[item.id] = label;
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }

  function resetSearch(next = '') {
    cancelPending();
    dirtyRef.current = false;
    escapeRef.current = false;
    if (!mountedRef.current) return;
    setSearchValue(next);
    setRemote(null);
    setLoading(false);
    setSearchError('');
  }

  function handleSearchChange(next: string) {
    const trimmed = truncateCodePoints(next.trim(), 256);
    if (trimmed === '' || (singleSelectedLabel !== undefined && next === singleSelectedLabel)) {
      resetSearch(next);
      return;
    }
    cancelPending();
    dirtyRef.current = true;
    escapeRef.current = false;
    setSearchValue(next);
    setRemote(null);
    setLoading(true);
    setSearchError('');
    const seq = seqRef.current;
    timerRef.current = setTimeout(() => {
      const controller = new AbortController();
      abortRef.current = controller;
      void search(trimmed, controller.signal).then((res) => {
        if (!mountedRef.current || seq !== seqRef.current) return;
        const items = aliasType === 'addresses' && excludeDynamic
          ? res.items.filter((item) => !isDynamicAddressAlias(item))
          : res.items;
        setRemote({ query: trimmed, items });
        rememberLabels(items);
        onItemsResolvedRef.current?.(res.items);
        setLoading(false);
        setSearchError('');
      }).catch((err: unknown) => {
        if (controller.signal.aborted || !mountedRef.current || seq !== seqRef.current) return;
        if (err instanceof ApiError && err.status === 401) {
          onSessionLostRef.current?.();
          return;
        }
        setRemote({ query: trimmed, items: [] });
        setLoading(false);
        setSearchError(t('aliases.picker.searchFailed'));
      });
    }, debounceMs);
  }

  const remoteById = useMemo(() => {
    const map = new Map<string, AliasSearchItem>();
    if (remote) {
      for (const item of remote.items) map.set(item.id, item);
    }
    return map;
  }, [remote]);

  // Literal values are parsed synchronously so typing a literal IP/CIDR/range/port is never blocked by search latency or errors.
  const literalOptions = useMemo<LiteralOption[]>(() => {
    const trimmed = searchValue.trim();
    if (!trimmed || (singleSelectedLabel !== undefined && searchValue === singleSelectedLabel)) {
      return [];
    }
    const literals = parseAliasLiterals(aliasType, trimmed, { family, kind });
    return excludeRanges ? literals.filter(({ value }) => !value.includes('-')) : literals;
  }, [searchValue, singleSelectedLabel, aliasType, family, kind, excludeRanges]);

  const literalByValue = useMemo(() => {
    const map = new Map<string, LiteralOption>();
    for (const option of literalOptions) map.set(option.value, option);
    return map;
  }, [literalOptions]);

  const data = useMemo<AliasOption[]>(() => {
    const base = remote
      ? remote.items.map((item) => ({ value: item.id, label: itemLabel(item) }))
      : initialOptions;
    const seen = new Set(base.map((o) => o.value));
    const extras: AliasOption[] = [];
    for (const option of literalOptions) {
      if (!seen.has(option.value)) {
        seen.add(option.value);
        extras.push({ value: option.value, label: option.value });
      }
    }
    for (const id of new Set(selected)) {
      if (!id || seen.has(id)) continue;
      seen.add(id);
      extras.push({ value: id, label: labelForValue(aliasType, id, initialById, knownLabels) });
    }
    return extras.length > 0 ? [...base, ...extras] : base;
  }, [remote, initialOptions, literalOptions, selected, aliasType, initialById, knownLabels]);

  const filter: OptionsFilter = ({ options }) => {
    const trimmed = searchValue.trim();
    if (trimmed === '' || (singleSelectedLabel !== undefined && searchValue === singleSelectedLabel)) {
      return options;
    }
    if (remote || loading) {
      return options.filter((o: ComboboxParsedItem) => 'value' in o && (remoteById.has(o.value) || literalByValue.has(o.value)));
    }
    return options;
  };

  function renderOption({ option }: { option: ComboboxItem }) {
    const literal = literalByValue.get(option.value);
    if (literal) {
      return (
        <div>
          <Text size="sm" fw={500} component="div">{literal.optionLabel}</Text>
          <Text size="xs" c="dimmed" component="div">{literal.hint}</Text>
        </div>
      );
    }
    const item = remoteById.get(option.value);
    if (item) {
      return (
        <div>
          <Text size="sm" component="div">{item.id.startsWith('combined:') ? itemLabel(item) : <Highlighted segments={item.highlights} />}</Text>
          {item.family && <Text size="xs" c="dimmed" component="div">{t(`aliases.list.${item.family}`)}</Text>}
          {summaryText(item) && (
            <Text size="xs" c="dimmed" component="div"><Summary item={item} /></Text>
          )}
        </div>
      );
    }
    if (option.label === t('aliases.picker.missing', { id: option.value })) {
      return <Text size="sm" className="error-text">{option.label}</Text>;
    }
    return option.label;
  }

  function disarmLiteral() {
    dirtyRef.current = false;
  }

  function flushLiteral(commit: (literalValue: string) => void): boolean {
    if (escapeRef.current) {
      escapeRef.current = false;
      dirtyRef.current = false;
      return false;
    }
    if (dirtyRef.current && literalOptions.length === 1) {
      dirtyRef.current = false;
      commit(literalOptions[0].value);
      return true;
    }
    return false;
  }

  function handleLiteralKeyDown(event: KeyboardEvent<HTMLInputElement>, commit: (literalValue: string) => void) {
    if (event.key === 'Escape') {
      escapeRef.current = true;
      dirtyRef.current = false;
      return;
    }
    if (event.key !== 'Enter') return;
    if (event.currentTarget.getAttribute('aria-activedescendant')) return;
    if (literalOptions.length === 1) {
      event.preventDefault();
      dirtyRef.current = false;
      commit(literalOptions[0].value);
    } else if (searchValue.trim() !== '' && (singleSelectedLabel === undefined || searchValue !== singleSelectedLabel)) {
      // Prevent Enter from submitting an enclosing form while typing an invalid literal, ambiguous port, or partial alias name.
      event.preventDefault();
    }
  }

  const emptyMessage = searchError || (loading ? t('aliases.picker.searching') : nothingFoundMessage);

  return {
    data,
    searchValue,
    loading,
    filter,
    emptyMessage,
    handleSearchChange,
    renderOption,
    resetSearch,
    disarmLiteral,
    flushLiteral,
    handleLiteralKeyDown,
  };
}

export function AliasMultiSelect(props: AliasMultiSelectProps) {
  const {
    api, aliasType, kind, family, excludeGroups, excludeDynamic, lists, excludeRanges, exclude, initialOptions, value, onChange,
    label, description, placeholder, error, clearable, readOnly, nothingFoundMessage, debounceMs,
    onItemsResolved, onSessionLost,
  } = props;

  const {
    data, searchValue, loading, filter, emptyMessage, handleSearchChange, renderOption, resetSearch,
    disarmLiteral, flushLiteral, handleLiteralKeyDown,
  } = useAliasSearch({
    api,
    aliasType,
    kind,
    family,
    excludeGroups,
    excludeDynamic,
    lists,
    excludeRanges,
    exclude,
    initialOptions,
    selected: value,
    nothingFoundMessage: nothingFoundMessage ?? defaultNothingFound(aliasType),
    debounceMs,
    onItemsResolved,
    onSessionLost,
  });

  function commitLiteral(literalValue: string) {
    if (!value.includes(literalValue)) {
      onChange([...value, literalValue]);
    }
    resetSearch('');
  }

  return (
    <MultiSelect
      label={label}
      description={description}
      placeholder={placeholder}
      data={data}
      value={value}
      error={error || undefined}
      searchable
      clearable={clearable}
      readOnly={readOnly}
      searchValue={searchValue}
      onSearchChange={handleSearchChange}
      onKeyDown={(event) => handleLiteralKeyDown(event, commitLiteral)}
      onBlur={() => { flushLiteral(commitLiteral); }}
      onDropdownClose={() => {
        if (!flushLiteral(commitLiteral)) resetSearch('');
      }}
      filter={filter}
      renderOption={renderOption}
      rightSection={loading ? <Loader size="xs" /> : undefined}
      nothingFoundMessage={emptyMessage}
      onChange={(next) => {
        disarmLiteral();
        onChange(Array.from(new Set(next)));
      }}
    />
  );
}

export function AliasSelect(props: AliasSelectProps) {
  const {
    api, aliasType, kind, family, excludeGroups, excludeDynamic, lists, exclude, initialOptions, value, onChange,
    label, description, placeholder, error, clearable, nothingFoundMessage, debounceMs,
    onItemsResolved, onSessionLost,
  } = props;
  const selected = useMemo(() => (value ? [value] : []), [value]);
  const lastPickedLabelRef = useRef<string | null>(null);

  const {
    data, searchValue, loading, filter, emptyMessage, handleSearchChange, renderOption, resetSearch,
    disarmLiteral, flushLiteral, handleLiteralKeyDown,
  } = useAliasSearch({
    api,
    aliasType,
    kind,
    family,
    excludeGroups,
    excludeDynamic,
    lists,
    exclude,
    initialOptions,
    selected,
    singleSelected: value ?? undefined,
    nothingFoundMessage: nothingFoundMessage ?? defaultNothingFound(aliasType),
    debounceMs,
    onItemsResolved,
    onSessionLost,
  });

  function handleChange(next: string | null) {
    disarmLiteral();
    const chosen = next ? data.find((o) => o.value === next)?.label ?? next : '';
    lastPickedLabelRef.current = next ? chosen : null;
    onChange(next);
    resetSearch(chosen);
  }

  return (
    <Select
      label={label}
      description={description}
      placeholder={placeholder}
      data={data}
      value={value}
      error={error || undefined}
      searchable
      clearable={clearable}
      searchValue={searchValue}
      onSearchChange={(next) => {
        lastPickedLabelRef.current = null;
        handleSearchChange(next);
      }}
      onKeyDown={(event) => handleLiteralKeyDown(event, handleChange)}
      onBlur={() => {
        if (lastPickedLabelRef.current === null) flushLiteral(handleChange);
      }}
      onDropdownOpen={() => { lastPickedLabelRef.current = null; }}
      onDropdownClose={() => {
        if (lastPickedLabelRef.current === null && flushLiteral(handleChange)) return;
        const picked = lastPickedLabelRef.current;
        lastPickedLabelRef.current = null;
        const chosen = picked ?? (value ? data.find((o) => o.value === value)?.label ?? value : '');
        resetSearch(chosen);
      }}
      filter={filter}
      renderOption={renderOption}
      rightSection={loading ? <Loader size="xs" /> : undefined}
      nothingFoundMessage={emptyMessage}
      onChange={handleChange}
    />
  );
}
