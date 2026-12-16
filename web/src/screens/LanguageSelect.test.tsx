import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { chooseLocale } from '../i18n';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { render, screen, waitFor } from '../test/render';
import { LanguageSelect } from './LanguageSelect';
import { LoginScreen } from './LoginScreen';
import { SessionScreen } from './SessionScreen';

// A second shipped locale, so that there is something to pick.
vi.mock('../i18n', async (importOriginal) => ({ ...await importOriginal<typeof import('../i18n')>(), locales: ['en', 'de'], chooseLocale: vi.fn() }));

afterEach(() => {
  vi.mocked(chooseLocale).mockClear();
  vi.restoreAllMocks();
});

async function pickDeutsch() {
  const user = userEvent.setup();
  await user.click(await screen.findByLabelText('Language', { selector: 'input' }));
  await user.click(await screen.findByRole('option', { name: 'Deutsch' }));
}

describe('LanguageSelect', () => {
  it('keeps the login screen pick in this browser only', async () => {
    const fetchMock = fetchRoutes({});
    render(<LoginScreen api={new ApiClient()} onLogin={vi.fn()} />);
    await pickDeutsch();
    expect(chooseLocale).toHaveBeenCalledWith('de');
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(['/api/v1/session/oidc']);
  });

  it('saves the account language beside its other preferences, then applies it', async () => {
    const fetchMock = fetchRoutes({
      '/api/v1/sessions': () => jsonResponse(200, { items: [] }),
      '/api/v1/session/preferences': { dashboard: { hidden: ['interfaces'] } },
      'PUT /api/v1/session/preferences': (init) => jsonResponse(200, JSON.parse(String(init?.body))),
    });
    render(<SessionScreen api={new ApiClient('csrf-tok')} session={session([])} onSessionLost={vi.fn()} />);
    await pickDeutsch();
    await waitFor(() => expect(chooseLocale).toHaveBeenCalledWith('de'));
    const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
    expect(JSON.parse(String(put?.[1]?.body))).toEqual({ dashboard: { hidden: ['interfaces'] }, language: 'de' });
  });

  it('shows a saved language this page does not ship, by its name', () => {
    render(<LanguageSelect value="fr" onChange={vi.fn()} />);
    expect(screen.getByLabelText('Language', { selector: 'input' })).toHaveValue('français');
  });

  it('keeps the page language when the account language is not saved', async () => {
    fetchRoutes({
      '/api/v1/sessions': () => jsonResponse(200, { items: [] }),
      '/api/v1/session/preferences': {},
      'PUT /api/v1/session/preferences': () => jsonResponse(503, { error: { code: 'STORE_UNAVAILABLE', message: 'Preferences are temporarily unavailable.', details: [] } }),
    });
    render(<SessionScreen api={new ApiClient('csrf-tok')} session={session([])} onSessionLost={vi.fn()} />);
    await pickDeutsch();
    expect(await screen.findByRole('alert')).toHaveTextContent('The language was not saved');
    expect(chooseLocale).not.toHaveBeenCalled();
  });
});
