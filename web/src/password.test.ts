import { expect, it, vi } from 'vitest';
import { ApiClient, ApiError } from './api';
import { passwordChangeFailed } from './password';
import { fetchRoutes, jsonResponse } from './test/fetch';

it('ends the page when the browser holds another session by the time a password is refused', async () => {
  const fetch = fetchRoutes({ '/api/v1/session': jsonResponse(403, { error: { code: 'CSRF_FAILED', message: 'Reload the page.', details: [] } }) });
  const lost = vi.fn();
  const setError = vi.fn();
  await passwordChangeFailed(new ApiClient('csrf'), new ApiError(401, 'AUTHENTICATION_FAILED', 'Wrong password.'), setError, lost);
  expect(new Headers(fetch.mock.calls[0][1]?.headers).get('X-Andaru-CSRF')).toBe('csrf');
  expect(lost).toHaveBeenCalledOnce();
  expect(setError).not.toHaveBeenCalled();
});
