import { t } from './i18n';
import type { Role, User } from './types';

// roleNames are an account's roles as a person reads them; one that no longer exists keeps its ID.
export function roleNames(user: User, roles: Role[]): string {
  return (user.roleIds ?? []).map((id) => roles.find((role) => role.id === id)?.name ?? t('users.missingRole', { id })).join(', ') || t('common.none');
}
