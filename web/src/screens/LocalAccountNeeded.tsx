import { Text } from '@mantine/core';
import { t } from '../i18n';

// LocalAccountNeeded stands in place of a password prompt for an account that has no password (useProviderAccount).
export function LocalAccountNeeded() {
  return <Text size="sm" c="dimmed">{t('account.localNeeded')}</Text>;
}
