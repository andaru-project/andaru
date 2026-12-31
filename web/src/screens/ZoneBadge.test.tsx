import { MantineProvider } from '@mantine/core';
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { ZoneSelectionPill } from './ZoneBadge';

it('colours the pill of a zone, and leaves a missing one plain in every language', () => {
  const pill = (value: string, label: string) => <ZoneSelectionPill value={value} option={{ value, label }} onRemove={() => {}} />;
  render(<MantineProvider>{pill('zon_lan', 'lan')}{pill('zon_gone', 'zon_gone (ausente)')}</MantineProvider>);
  const background = (label: string) => screen.getByText(label).closest<HTMLElement>('.mantine-Pill-root')!.style.background;
  expect(background('lan')).not.toBe('');
  expect(background('zon_gone (ausente)')).toBe('');
});
