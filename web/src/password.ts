import { ApiClient, ApiError, apiErrorMessage } from './api';
import { t } from './i18n';

// newPasswordError is the form's refusal of a new password the engine would refuse, or '' when it may be sent.
export function newPasswordError(newPassword: string, confirmation: string) {
  const length = Array.from(newPassword).length;
  if (length < 8 || length > 128 || new TextEncoder().encode(newPassword).length > 512 || newPassword.includes('\0')) return t('users.password.invalid');
  return newPassword === confirmation ? '' : t('users.password.mismatch');
}

// newPasswordRefusal is the form's refusal of a new password and the field it is about: the new password itself,
// or, when that is fit to use, its confirmation. null when it may be sent.
export function newPasswordRefusal(newPassword: string, confirmation: string): { field: 'new' | 'confirm'; message: string } | null {
  const message = newPasswordError(newPassword, confirmation);
  if (!message) return null;
  return { field: newPasswordError(newPassword, newPassword) ? 'new' : 'confirm', message };
}

// passwordChangeFailed reports a refused password change. A wrong current password answers 401 as a lost session
// does; only a session that no longer reads is lost.
export async function passwordChangeFailed(api: ApiClient, error: unknown, setError: (message: string) => void, onSessionLost: () => void) {
  if (error instanceof ApiError && error.status === 401) {
    try {
      await api.currentSession();
    } catch (probe) {
      if (probe instanceof ApiError && probe.status === 401) {
        onSessionLost();
        return;
      }
    }
  }
  setError(apiErrorMessage(error));
}
