import '@mantine/core/styles.css';
import './theme.css';
import './styles.css';
import { MantineProvider } from '@mantine/core';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { t } from './i18n';
import { theme } from './theme';

const element = document.getElementById('root');
if (!element) throw new Error(t('app.rootMissing'));

createRoot(element).render(<StrictMode><MantineProvider defaultColorScheme="auto" theme={theme} withCssVariables={false}><App /></MantineProvider></StrictMode>);
