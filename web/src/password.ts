import { t } from './i18n';

// newPasswordError is the form's refusal of a new password the engine would refuse, or '' when it may be sent.
export function newPasswordError(newPassword: string, confirmation: string) {
  const length = Array.from(newPassword).length;
  if (length < 8 || length > 128 || new TextEncoder().encode(newPassword).length > 512 || newPassword.includes('\0')) return t('users.password.invalid');
  return newPassword === confirmation ? '' : t('users.password.mismatch');
}
