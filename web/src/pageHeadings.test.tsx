import { MemoryRouter } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from './api';
import { pageTitles } from './pages';
import { Shell } from './Shell';
import { fetchRoutes, jsonResponse } from './test/fetch';
import { session } from './test/fixtures';
import { render, screen } from './test/render';

const readAll = session(['configuration.read', 'status.read', 'addons.read', 'users.read', 'audit.read', 'logs.read', 'notifications.read', 'vpn.read', 'tokens.manageSelf', 'backups.create']);

// The heading says where the user is, and takes the focus (AppFrame).
it.each([...Object.entries(pageTitles), ['/system/addons/x', 'Add-on'], ['/network/devices/x', 'Device']])('says which page it is when nothing can be read: %s', async (path, title) => {
  fetchRoutes({ '/api/': () => jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Not now.' } }) });
  render(<MemoryRouter initialEntries={[path]}><Shell api={new ApiClient('csrf')} session={readAll} connected onLogout={vi.fn()} onSessionLost={vi.fn()} onFactoryReset={vi.fn()} /></MemoryRouter>);
  expect(await screen.findByRole('heading', { level: 2, ...(path.endsWith('/x') && { name: title }) })).toBeVisible();
  expect(document.title).toBe(`${title} — Andaru`); // no other page took its place
});
