import { Select } from '@mantine/core';
import { languageName, locale, locales, t } from '../i18n';

interface LanguageSelectProps {
  disabled?: boolean;
  onChange(tag: string): void;
}

// The shipped locales, each named in its own language so that anyone can find theirs.
export function LanguageSelect({ disabled, onChange }: LanguageSelectProps) {
  return (
    <Select
      label={t('language.label')}
      data={locales.map((tag) => ({ value: tag, label: languageName(tag) }))}
      value={locale}
      allowDeselect={false}
      disabled={disabled}
      maw={320}
      // Each name is in its own language, so a screen reader reads it in that language's voice.
      renderOption={({ option }) => <span lang={option.value}>{option.label}</span>}
      onChange={(tag) => { if (tag) onChange(tag); }}
    />
  );
}
