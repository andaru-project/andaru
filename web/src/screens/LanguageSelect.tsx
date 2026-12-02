import { Select } from '@mantine/core';
import { languageName, locale, locales, t } from '../i18n';

interface LanguageSelectProps {
  disabled?: boolean;
  // A small selector named only for assistive technology, for a corner of the page.
  compact?: boolean;
  // value is the chosen tag, the page's own locale when not given; description and error are a field's.
  value?: string;
  description?: string;
  error?: string;
  onChange(tag: string): void;
}

// The shipped locales, each named in its own language so that anyone can find theirs.
export function LanguageSelect({ disabled, compact, value = locale, description, error, onChange }: LanguageSelectProps) {
  return (
    <Select
      label={compact ? undefined : t('language.label')}
      aria-label={compact ? t('language.label') : undefined}
      size={compact ? 'xs' : undefined}
      w={compact ? '11rem' : undefined}
      comboboxProps={compact ? { width: 'max-content', position: 'bottom-end' } : undefined}
      data={locales.map((tag) => ({ value: tag, label: languageName(tag) }))}
      value={value}
      description={description}
      error={error}
      allowDeselect={false}
      disabled={disabled}
      maw={320}
      // Each name is in its own language, so a screen reader reads it in that language's voice.
      renderOption={({ option }) => <span lang={option.value}>{option.label}</span>}
      onChange={(tag) => { if (tag) onChange(tag); }}
    />
  );
}
