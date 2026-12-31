import { Checkbox, DEFAULT_THEME, MantineProvider, Radio } from '@mantine/core';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import { theme } from './theme';

// The build rewrites light-dark() into two variables that nothing sets, so a colour written with it is no
// colour at all in production: the page's ground, error text and diff tints were lost that way. Colours for
// the dark scheme go under its selector instead.
const read = (file: string) => readFileSync(file, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');

function listTsxFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listTsxFiles(full));
    else if (entry.name.endsWith('.tsx') && !entry.name.endsWith('.test.tsx')) out.push(full);
  }
  return out;
}

it('uses no light-dark() in the stylesheets', () => {
  for (const file of ['src/styles.css', 'src/theme.css', 'src/netplane/styles.css']) expect(read(file)).not.toContain('light-dark(');
});

it('gives each colour it took out of light-dark() its dark value under the dark scheme', () => {
  const dark = /:root\[data-mantine-color-scheme="dark"\] \{([^}]*)\}/.exec(read('src/styles.css'))?.[1] ?? '';
  for (const name of ['--andaru-ground', '--andaru-error-text', '--andaru-warning-text', '--andaru-diff-old', '--andaru-diff-new']) expect(dark).toContain(`${name}:`);
});

// The rule for links inside an alert would write a button's text in the alert's ink, 2.7:1 on the button's blue.
it('leaves a link drawn as a button inside an alert its own colours', () => {
  expect(read('src/styles.css')).toContain('.mantine-Alert-root a:not(.mantine-Button-root) {');
});

// The navbar is as tall as the viewport: the links under the fold are reached by scrolling it.
it('scrolls the navigation', () => {
  expect(/\.app-navbar \{[^}]*overflow-y: auto/.test(read('src/styles.css'))).toBe(true);
});

// On a phone a dialog is as wide as the screen, not a share of the page: a dropdown that overflowed the page
// widened the dialog with it and the two chased each other.
it('sizes a phone dialog by the screen', () => {
  expect(/\.mantine-Modal-content \{[^}]*flex: 0 0 100vw/.test(read('src/styles.css'))).toBe(true);
});

// The dashboard counts its columns from its width: the scrollbar's room is kept, so its coming and going does not
// change that count and flip the layout back and forth.
it('keeps the scrollbar gutter', () => {
  expect(/html \{[^}]*scrollbar-gutter: stable/.test(read('src/styles.css'))).toBe(true);
});

// On a phone a side panel is as wide as the screen, as a dialog is: its own size is wider than a phone.
it('sizes a phone side panel by the screen', () => {
  expect(/\.mantine-Drawer-content \{\s*flex: 0 0 100vw;\s*max-width: 100%/.test(read('src/styles.css'))).toBe(true);
});

// Download and upload are told apart by more than strength: upload is dashed.
it('draws upload dashed', () => {
  expect(/path\.traffic-sent \{[^}]*stroke-dasharray/.test(read('src/styles.css'))).toBe(true);
});

// Andaru's CSP (style-src 'self') blocks Mantine InlineStyles <style> tags injected by SimpleGrid/Grid and responsive props,
// and Andaru's .data-table mobile stacking expects data-label attributes that Netplane tables do not carry.
it('uses no Mantine SimpleGrid/Grid, responsive style objects, or unlabelled .data-table under src/netplane/', () => {
  for (const file of listTsxFiles('src/netplane')) {
    const src = readFileSync(file, 'utf8');
    expect(src, `${file} must not use SimpleGrid or Grid`).not.toMatch(/\bSimpleGrid\b|<Grid\b/);
    expect(src, `${file} must not use responsive style objects`).not.toMatch(/=\{\{[^}]*\b(?:base|xs|sm|md|lg|xl)\s*:/);
    expect(src, `${file} must use np-data-table instead of data-table`).not.toContain('className="data-table"');
  }
});

// A cell's data-label is its column's name in the page language: a rule keyed on it stops matching in any other.
// Rules pick a column by its data-column, which every screen writes the same in every language.
it('picks table columns by data-column, never by their translated label', () => {
  const css = read('src/styles.css');
  expect(css).not.toMatch(/\[data-label=/);
  const tsx = listTsxFiles('src').map((file) => readFileSync(file, 'utf8')).join('\n');
  for (const [, column] of css.matchAll(/\[data-column="([^"]+)"\]/g)) expect(tsx).toContain(`data-column="${column}"`);
});

// An invalid field's placeholder stays dimmed: Mantine draws it in the error colour, which reads as a typed value.
it('keeps an invalid field\'s placeholder dimmed', () => {
  expect(/:root\[data-mantine-color-scheme\] \[data-error\],\s*:root\[data-mantine-color-scheme\] \[data-error\] \.mantine-InputPlaceholder-placeholder \{\s*--input-placeholder-color: var\(--mantine-color-placeholder\)/.test(read('src/styles.css'))).toBe(true);
});

// A short form's Save and Cancel sit at the side panel's foot, as a long one's do.
it('keeps a side panel\'s actions at its foot', () => {
  const css = read('src/styles.css');
  expect(/\.mantine-Drawer-body :has\(\.drawer-actions\) \{[^}]*flex: 1 0 auto/.test(css)).toBe(true);
  expect(/\.drawer-actions \{[^}]*margin-top: auto/.test(css)).toBe(true);
});

// A choice that scrolls behind the actions would take their taps: Cancel would pick it. The panel's header, at 1000, is over all.
it('keeps a side panel\'s actions over the layers that Mantine gives what scrolls behind them', () => {
  const layers = [...readFileSync('node_modules/@mantine/core/styles.css', 'utf8').matchAll(/z-index:\s*(\d+)/g)].map(([, layer]) => Number(layer)).filter((layer) => layer < 1000);
  expect(layers.length).toBeGreaterThan(0);
  expect(Number(/\.drawer-actions \{[^}]*z-index: (\d+)/.exec(read('src/styles.css'))?.[1])).toBeGreaterThan(Math.max(...layers));
});

// A toast over a side panel took the presses on Cancel and Save, and left the page.
it('shows no toast over a side panel, a dialog or a phone\'s navigation', () => {
  const phone = [...read('src/styles.css').matchAll(/\n@media \(max-width: 56\.24375em\) \{[\s\S]*?\n\}/g)].join('');
  expect(phone).toMatch(/\n  \.app-shell\[data-nav-open\] \.notification-toast-stack \{\s*display: none/);
  expect(/body:has\(\[aria-modal="true"\]\) \.notification-toast-stack \{\s*display: none/.test(read('src/styles.css'))).toBe(true);
});

// At the top right a toast would cover the open account menu, and a phone's navigation.
it('shows a toast below the header, and under its menus and the navigation', () => {
  const rule = (name: string) => new RegExp(String.raw`\n\.${name} \{[^}]*\}`).exec(read('src/styles.css'))?.[0];
  const stack = rule('notification-toast-stack');
  const place = rule('notification-toasts');
  expect(stack).toMatch(/margin-left: auto;\s*max-width: 24rem;/);
  expect(stack).toMatch(/\n  left: 0;[^}]*\n  position: absolute;\n  right: 0;/);
  expect(read('src/styles.css')).toMatch(/\n@media \(max-width: 37\.4375em\) \{\s*\.notification-toast-stack \{\s*max-width: none;/);
  // Beside the link, a press does nothing.
  expect(rule('notification-toast-open')).toMatch(/align-self: flex-start;/);
  expect(place).toMatch(/\n  bottom: 50%;\n  height: 0;\n  margin-bottom: calc\(-1 \* var\(--mantine-spacing-md\)\);\n  position: sticky;\n  top: calc\(var\(--app-shell-header-height\)/);
  const app = /--mantine-z-index-app: (\d+)/.exec(readFileSync('node_modules/@mantine/core/styles.css', 'utf8'))?.[1];
  expect(Number(/z-index: (\d+)/.exec(place ?? '')?.[1])).toBeLessThan(Number(app));
});

// Mantine gives the scrollbar of a table the layer 1001, above a panel's header and its Cancel and Save.
it('keeps the scrollbar of a table in a panel or a dialog under its header and actions', () => {
  expect(/\.mantine-Drawer-body \.mantine-ScrollArea-root,\s*\.mantine-Modal-body \.mantine-ScrollArea-root \{\s*isolation: isolate/.test(read('src/styles.css'))).toBe(true);
});

// On a phone a row of several fields is one field per line.
it('stacks a row of fields on a phone', () => {
  expect(/@media \(max-width: 37\.4375em\) \{\s*\.field-row \{[^}]*flex-direction: column/.test(read('src/styles.css'))).toBe(true);
});

// On a phone what a finger hits is 44px high: a tab, a checkbox's or radio button's label, and a link that stands alone.
it('makes tabs, checkboxes, radio buttons and links that stand alone 44px high on a phone', () => {
  const phone = /@media \(max-width: 56\.24375em\) \{\s*\.mantine-ActionIcon-root[\s\S]*?\n\}/.exec(read('src/styles.css'))?.[0];
  const height = String.raw`padding-block: calc\(\(2\.75rem - 1lh\) / 2\);`;
  expect(phone).toMatch(/\.mantine-Tabs-tab,[^{}]*\{\s*min-height: 2\.75rem;/);
  expect(phone).toMatch(new RegExp(String.raw`\.mantine-Checkbox-label,\s*\.mantine-Radio-label \{\s*${height}`));
  expect(phone).toMatch(/\.mantine-Checkbox-input::before,\s*\.mantine-Radio-radio::before \{[^}]*inset: calc\(-0\.75rem - 1px\);/);
  for (const [control, name] of [[createElement(Checkbox), 'mantine-Checkbox-input'], [createElement(Radio), 'mantine-Radio-radio']] as const) {
    expect(renderToStaticMarkup(createElement(MantineProvider, null, control))).toMatch(new RegExp(`<input[^>]*${name}`));
  }
  expect(phone).toMatch(/\.facts \.mantine-Anchor-root \{\s*margin-block: /);
  expect(phone).toMatch(new RegExp(String.raw`:is\(\.mantine-Group-root, \.mantine-Stack-root, td, \.fixed-rules > li\) > \.mantine-Anchor-root,\s*\.notification-toast-open,\s*\.login-source \{\s*display: inline-block;\s*${height}`));
});

// tabRow.ts scrolls the row and says at which side it goes on; without these rules that shows nowhere.
it('keeps tabs on one line that scrolls, and fades it where it is cut off', () => {
  const css = read('src/styles.css');
  const row = /^\.mantine-Tabs-list \{[^}]*\}/m.exec(css)?.[0];
  expect(row).toContain('flex-wrap: nowrap;');
  expect(row).toContain('overflow-x: auto;');
  expect(row).toContain('scroll-padding-inline: 32px;');
  expect(row).toMatch(/mask-image: [^;]*--fade-before[^;]*--fade-after/);
  for (const side of ['before', 'after']) expect(css).toContain(`.mantine-Tabs-list[data-more-${side}] {\n  --fade-${side}: 32px;`);
});

// Netplane's stylesheet needs no rule of its own: its page loads this one too.
it('stops every transition for whoever asks for less motion', () => {
  expect(read('src/styles.css')).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*\*,\s*::before,\s*::after \{\s*transition: none !important/);
  expect(read('src/netplaneMain.tsx')).toContain("import './styles.css'");
  expect(theme.respectReducedMotion).toBe(true);
});

// Forced colours take the tabs' own colours away: without these rules the chosen tab looks like the others.
it('marks the chosen tab when the system forces its colours', () => {
  const forced = /@media \(forced-colors: active\) \{\s*\.mantine-Tabs-list([\s\S]*?)\n\}/.exec(read('src/styles.css'))?.[1] ?? '';
  expect(forced).toMatch(/\.mantine-Tabs-tab:not\(\[data-active\]\) \{\s*border-bottom: 4px solid Canvas;/);
  expect(forced).toMatch(/\.mantine-Tabs-tab\[data-active\] \{\s*border-bottom: 4px solid Highlight;/);
});

it.each([
  ['the chosen segment', '.mantine-SegmentedControl-indicator', 'background: Highlight;'],
  ['its text, also disabled, and its focus ring', '.mantine-SegmentedControl-input:checked + .mantine-SegmentedControl-label', '--mantine-color-disabled-color: HighlightText; --mantine-primary-color-filled: CanvasText; color: HighlightText; forced-color-adjust: none;'],
  ['the frame of the segments', '.mantine-SegmentedControl-root', 'border: 1px solid CanvasText;'],
  ['a tick', '.mantine-Checkbox-icon', 'color: CanvasText !important;'],
  ['the frame of a switch', '.mantine-Switch-track', 'border: 1px solid CanvasText;'],
  ['the knob', '.mantine-Switch-thumb', 'background: CanvasText;'],
  ['a switch that is on', '.mantine-Switch-input:checked + .mantine-Switch-track', 'background: Highlight;'],
  ['its knob', '.mantine-Switch-input:checked + .mantine-Switch-track .mantine-Switch-thumb', 'background: HighlightText;'],
  ['no bar at the other pages in the menu', '.nav-item', 'border-left-color: Canvas;'],
  ['the open page and the chosen button', '.nav-item[data-active], .nav-item[data-active]:hover, .np-vlan-pill.active[aria-pressed="true"], .mantine-Button-root[aria-pressed="true"], .mantine-Button-root[aria-checked="true"], [data-combobox-selected]', '--mantine-primary-color-filled: CanvasText; background: Highlight; border-color: Highlight; color: HighlightText; forced-color-adjust: none;'],
  ['the badges in them', '.nav-item .mantine-Badge-root, .np-vlan-pill .mantine-Badge-root', 'forced-color-adjust: auto;'],
  ['the chosen port and row', '.np-port-tile.selected::after, .np-alert-row.selected::after', "border: 3px solid Highlight; border-radius: 2px; content: ''; inset: 2px; pointer-events: none; position: absolute;"],
  ['no bar at a row without a severity', '.np-alert-row:not(.crit, .warn)', 'border-left-color: Canvas;'],
  ['the frame of a progress bar', '.mantine-Progress-root', 'outline: 1px solid CanvasText;'],
  ['its length', '.mantine-Progress-section', 'background-color: Highlight;'],
  ['work of unknown length', '.mantine-Progress-section[data-animated]', 'background-image: linear-gradient(45deg, Canvas 25%, transparent 25% 50%, Canvas 50% 75%, transparent 75%); forced-color-adjust: none;'],
  ['what the option of a list holds', '[data-combobox-selected] *', 'background-color: transparent !important; color: HighlightText !important;'],
  ['the colours to choose from', '.mantine-ColorSwatch-root', 'forced-color-adjust: none;'],
  ['the dots', '.mantine-Badge-root[data-variant="dot"]::before, .addon-error-dot, .np-port-led, .np-vlan-swatch, .traffic-dot', 'forced-color-adjust: none; outline: 1px solid CanvasText;'],
])('shows %s when the system forces its colours', (_, selector, declarations) => {
  const css = read('src/styles.css').replace(/\/\*[\s\S]*?\*\//g, '');
  const forced = css.slice(css.indexOf('@media (forced-colors: active)')).replace(/\s+/g, ' ');
  expect(forced).toContain(` ${selector} { ${declarations} }`);
});

// Mantine's own are under 4.5:1 on the tint of a light badge in the light scheme.
it('writes light badges in a colour that reads on their tint', () => {
  const css = read('src/styles.css');
  const luminance = (hex: string) => {
    const [r, g, b] = [1, 3, 5].map((at) => parseInt(hex.slice(at, at + 2), 16) / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  for (const color of ['yellow', 'orange', 'green', 'teal']) {
    const text = new RegExp(`--mantine-color-${color}-light-color: (#[0-9a-f]{6});`).exec(css)?.[1] ?? '#ffffff';
    expect((luminance(DEFAULT_THEME.colors[color][1]) + 0.05) / (luminance(text) + 0.05), color).toBeGreaterThanOrEqual(4.5);
  }
});

// The blue of the focus ring is 2.2:1 on a dark yellow alert.
it('draws the focus ring inside an alert in the colour of the text', () => {
  expect(read('src/styles.css')).toMatch(/\.mantine-Alert-root :focus-visible \{\s*outline-color: var\(--mantine-color-text\);/);
});

// On a phone the box's name needs the room of the word Connected. A lost connection keeps its words.
it('keeps the word Connected for assistive technology on a phone', () => {
  expect(read('src/styles.css')).toMatch(/@media \(max-width: 37\.4375em\) \{[^}]*\.quiet-badge \.mantine-Badge-label \{\s*clip-path: inset\(50%\);(?![^}]*display)/);
  expect(read('src/AppFrame.tsx')).toContain("className={connected ? 'quiet-badge' : undefined}");
});
