import { Anchor } from '@mantine/core';
import { Link } from 'react-router';
import { t } from '../i18n';

// The link from a rule that logs to its packets in the firewall log. id is what the log calls the rule by, and name what a
// screen reader hears of it.
export function LoggedPackets({ id, name }: { id: string; name: string }) {
  return <Anchor component={Link} to={`/system/logs?source=firewall&rule=${encodeURIComponent(id)}&period=all`} size="xs" aria-label={t('rules.packetsOf', { name })}>{t('rules.packets')}</Anchor>;
}
