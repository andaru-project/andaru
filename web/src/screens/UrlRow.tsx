import { Button, CopyButton, Group, Text } from '@mantine/core';
import { Fragment } from 'react';
import { t } from '../i18n';
import { urlParts } from '../metricsEdit';

// BreakableUrl is a URL that may break only after its scheme and its path's slashes (urlParts).
export function BreakableUrl({ url }: { url: string }) {
  return urlParts(url).map((part, i) => <Fragment key={i}>{i > 0 && <wbr />}{part}</Fragment>);
}

// UrlRow is a URL to copy.
export function UrlRow({ url }: { url: string }) {
  return (
    <Group gap="xs" wrap="nowrap">
      <Text size="sm" ff="monospace" className="grow metrics-url"><BreakableUrl url={url} /></Text>
      <CopyButton value={url}>
        {({ copied, copy }) => (
          <Button size="compact-xs" variant="subtle" className="no-shrink" aria-label={copied ? undefined : t('common.copyItem', { item: url })} onClick={copy}>{copied ? t('common.copied') : t('common.copy')}</Button>
        )}
      </CopyButton>
    </Group>
  );
}
