import { Anchor, Badge, Group, List, Modal, Stack, Text } from '@mantine/core';
import { useCallback } from 'react';
import { Link } from 'react-router';
import type { ApiClient } from '../api';
import { locale, t } from '../i18n';
import { countryName } from '../pfbCountries';
import { Loaded } from '../screens/Loaded';
import { formatTimestamp, useTimeZone } from '../timezone';
import { useResource } from '../useResource';
import { holderText, useFeedNames } from './feedNames';

// A line of its own starts with a capital letter; in the firewall log the same words stand in a sentence.
const capital = (text: string) => text.charAt(0).toLocaleUpperCase(locale) + text.slice(1);

interface AnswerProps { api: ApiClient; address: string; onSessionLost(): void }
interface AddressBoxProps extends AnswerProps { opened: boolean; onClose(): void }

// AddressBox says which of pfBlockerNG's groups have an address now, and the feed behind each. It asks when it opens, and stays
// on the page when it closes, so that the focus goes back to the address.
export function AddressBox({ opened, onClose, ...asked }: AddressBoxProps) {
  return (
    <Modal opened={opened} onClose={onClose} title={t('pfb.address.title', { address: asked.address })} centered lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }} styles={{ title: { overflowWrap: 'anywhere' } }}>
      <Answer key={asked.address} {...asked} />
    </Modal>
  );
}

function Answer({ api, address, onSessionLost }: AnswerProps) {
  const timeZone = useTimeZone();
  const answer = useResource(useCallback(() => api.pfbAddress(address), [api, address]), onSessionLost);
  // For the feeds' names alone; without them a feed has Core's.
  const ipFeeds = useResource(useCallback(async () => (await api.config()).value.pfblockerng?.ipFeeds, [api]), onSessionLost).data;
  const feeds = useFeedNames(api, ipFeeds, onSessionLost);
  return (
    <Loaded resource={answer} what={t('pfb.address.what')}>
      {({ enabled, known, country, asn, asName, crowdSec, groups }) => {
        if (!enabled) return <Text size="sm">{t('pfb.unlocks.off')}</Text>;
        const where = [country && countryName(country), `${asn} ${asName}`.trim()].filter(Boolean).join(' · ');
        return (
          <Stack gap="sm">
            {where && <Text size="sm">{where}</Text>}
            {crowdSec && <Text size="sm">{t('pfb.address.crowdsec', { entry: crowdSec })}</Text>}
            {!known && <Text size="sm">{t('pfb.address.unknown')}</Text>}
            {known && groups.length === 0 && <Text size="sm">{t('pfb.address.none')}</Text>}
            {groups.length > 0 && (
              <List listStyleType="none" spacing="sm">
                {groups.map((g) => (
                  <List.Item key={g.id}>
                    <Group gap="xs">
                      <Anchor component={Link} size="sm" fw={600} to={`/pfblockerng/ip?family=${address.includes(':') ? 'ipv6' : 'ipv4'}&list=${encodeURIComponent(g.id)}`}>{g.name}</Anchor>
                      <Badge variant="light" color="gray">{t(`pfb.action.${g.action}`)}</Badge>
                    </Group>
                    {g.state === 'unlocked' && <Text size="sm">{t('pfb.address.unlocked', { time: formatTimestamp(g.unlockedUntil ?? '', timeZone) })}</Text>}
                    {g.state === 'exempt' && <Text size="sm">{t('pfb.address.exempt')}</Text>}
                    {g.state === 'unknown' && <Text size="sm">{t('pfb.address.unsure')}</Text>}
                    {g.feeds.map(({ feed, entry }) => <Text key={`${feed} ${entry}`} size="sm" c="dimmed" style={{ overflowWrap: 'anywhere' }}>{capital(holderText(feed, entry, feeds))}</Text>)}
                    {g.reputation && <Text size="sm">{t('pfb.address.reputation', { network: g.reputation })}</Text>}
                    {g.pending && <Text size="sm">{t('pfb.address.pending')}</Text>}
                  </List.Item>
                ))}
              </List>
            )}
            {known && <Text size="xs" c="dimmed">{t('pfb.address.now')}{groups.some((g) => g.action === 'deny') && ` ${t('pfb.address.first')}`}</Text>}
          </Stack>
        );
      }}
    </Loaded>
  );
}
