import '@mantine/core/styles.css';
import './theme.css';
import './styles.css';
import { MantineProvider } from '@mantine/core';
import { setNonce } from 'get-nonce';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { t } from './i18n';
import { theme } from './theme';

const element = document.getElementById('root');
if (!element) throw new Error(t('app.rootMissing'));

// The page's nonce (vite.config.ts, html.cspNonce): Mantine's <style> elements carry it, and so does the scroll lock's
// of a dialog (react-remove-scroll, through get-nonce), so the Content-Security-Policy allows them.
const nonce = document.querySelector<HTMLMetaElement>('meta[property="csp-nonce"]')?.nonce ?? '';
setNonce(nonce);

createRoot(element).render(<StrictMode><MantineProvider defaultColorScheme="auto" theme={theme} withCssVariables={false} getStyleNonce={() => nonce}><App /></MantineProvider></StrictMode>);
