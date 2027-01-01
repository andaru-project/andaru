import { ActionIcon, Anchor, Popover, Stack, Text } from '@mantine/core';
import type { ReactNode } from 'react';
import { t } from '../i18n';
import type { PfbCatalogFeed } from '../pfbCatalog';
import { external, names, namesOf } from './catalogText';

// FeedName is the name of a feed of the catalog, with the button that tells about it on the line of its last word.
export function FeedName({ children, ...about }: { feed: PfbCatalogFeed; title: string; shortName: string; feeds: PfbCatalogFeed[]; children: ReactNode }) {
  return <Text component="div" size="sm" fw={600} className="feed-name">{children}<span>{'\u00a0'}<FeedInfo {...about} /></span></Text>;
}

// FeedInfo is the button after the name of a feed of the catalog, and what it opens: the name that the logs have (shortName), and what
// else the catalog says of it.
function FeedInfo({ feed, title, shortName, feeds }: { feed: PfbCatalogFeed; title: string; shortName: string; feeds: PfbCatalogFeed[] }) {
  const line = (label: string, text: ReactNode) => <Text size="sm"><Text span inherit fw={600}>{label}</Text> {text}</Text>;
  // An address with a place for a key is none to open.
  const linked = /^https?:/.test(feed.source) && !/\{\w+\}|_API_KEY_/.test(feed.source);
  const includedIn = namesOf(feed.includedIn, feeds);
  return (
    <Popover width={340} position="bottom-start" shadow="md" withinPortal trapFocus returnFocus>
      <Popover.Target>
        <ActionIcon variant="subtle" size="sm" aria-label={t('pfb.feeds.about', { name: title })}>
          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" aria-hidden="true">
            <circle cx="8" cy="8" r="6.2" />
            <path d="M8 7.4v3.6M8 5v.1" />
          </svg>
        </ActionIcon>
      </Popover.Target>
      <Popover.Dropdown maw="calc(100vw - 1rem)">
        <Stack gap={6} style={{ overflowWrap: 'anywhere' }}>
          {line(t('pfb.feeds.about.shortName'), <Text span inherit ff="monospace">{shortName}</Text>)}
          {feed.info?.map((i) => <Text key={i.text} size="sm" className={i.warning ? 'warning-text' : undefined}>{i.warning && <Text span inherit fw={600}>{t('pfb.feeds.warning')} </Text>}{i.text}</Text>)}
          {line(t('pfb.feeds.about.address'), linked ? <Anchor inherit {...external(feed.source)}>{feed.source}</Anchor> : feed.source)}
          {feed.script && line(t('pfb.feeds.about.script'), <Text span inherit ff="monospace">{feed.script}</Text>)}
          {includedIn.length > 0 && line(t('pfb.feeds.about.includedIn'), names(includedIn))}
        </Stack>
      </Popover.Dropdown>
    </Popover>
  );
}
