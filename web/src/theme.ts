import { Alert, DEFAULT_THEME, TabsList, createTheme, defaultCssVariablesResolver, mergeMantineTheme } from '@mantine/core';
import { t } from './i18n';
import { tabRow } from './tabRow';

// Andaru's ink blue: links, focus and primary buttons. White is 7.8:1 on shade 6 (light scheme) and 4.9:1 on shade 5
// (dark scheme). The amber mark stays an accent (styles.css), never text on a light surface.
const andaru = ['#e8f3f9', '#cfe4f0', '#a3cbe0', '#72afcf', '#4a97bf', '#2a78a3', '#17577d', '#134a6b', '#114463', '#0c3149'] as const;

export const theme = createTheme({
  colors: { andaru },
  primaryColor: 'andaru',
  // Dark fills use shade 5, not Mantine's 8: the focus ring and the loader are drawn in the primary fill and must
  // show on a dark surface (3.2:1), and autoContrast picks its text colour from the light shade, which shade 8 breaks
  // for gray (black on a dark gray).
  primaryShade: { light: 6, dark: 5 },
  // Text on a filled colour is black or white, whichever reads: white on Mantine's green or yellow is under 3:1.
  autoContrast: true,
  // 0.23 keeps blue and pink on black text in both schemes; the ink blue (0.09, 0.17) stays on white.
  luminanceThreshold: 0.23,
  defaultRadius: 'sm',
  // Mantine 9.9.3 made 'pointer' its default; controls keep the arrow they had.
  cursorType: 'default',
  // Mantine's own transitions; styles.css does the same for the rest.
  respectReducedMotion: true,
  components: {
    // The button that closes a notice has only a cross: this is its name, unless the notice gives a better one.
    Alert: Alert.extend({ defaultProps: { closeButtonLabel: t('common.dismissNotice') } }),
    // The same for a dialog. The default is on the button, not on Modal and Drawer: a dialog's own closeButtonProps, such
    // as one that disables the button, would replace theirs whole.
    ModalCloseButton: { defaultProps: { 'aria-label': t('common.close') } },
    DrawerCloseButton: { defaultProps: { 'aria-label': t('common.close') } },
    // Every row of tabs, on every page.
    TabsList: TabsList.extend({ defaultProps: { ref: tabRow } }),
  },
});

// themeCss is the stylesheet MantineProvider would inject for this theme, as static text: andaru-web's
// Content-Security-Policy (style-src 'self') refuses injected <style> elements. Only what differs from Mantine's own
// stylesheet is emitted; theme.css holds the result, and theme.test.tsx keeps the two equal.
export function themeCss(): string {
  const base = defaultCssVariablesResolver(DEFAULT_THEME);
  const mine = defaultCssVariablesResolver(mergeMantineTheme(DEFAULT_THEME, theme));
  const block = (selector: string, key: 'variables' | 'light' | 'dark') => {
    const before: Record<string, string> = base[key];
    const lines = Object.entries(mine[key]).filter(([name, value]) => before[name] !== value).map(([name, value]) => `  ${name}: ${value};`);
    return lines.length ? `${selector} {\n${lines.join('\n')}\n}\n` : '';
  };
  return '/* Generated from theme.ts by `npm run theme`; do not edit. */\n'
    + block(':root, :host', 'variables')
    + block(':root[data-mantine-color-scheme="light"], :host([data-mantine-color-scheme="light"])', 'light')
    + block(':root[data-mantine-color-scheme="dark"], :host([data-mantine-color-scheme="dark"])', 'dark');
}
