import { Button } from '@mantine/core';
import { useEffect, useRef } from 'react';
import { focusOn } from '../focusOn';
import { t } from '../i18n';
import type { Resource } from '../useResource';

// ReloadButton stands in the message about a first read that failed. While it reads it is disabled, which can cost it the
// focus, and once the read succeeds it is gone: the focus then goes to the heading of the page, unless the person took
// it elsewhere.
export function ReloadButton({ resource: { loading, reload } }: { resource: Pick<Resource<unknown>, 'loading' | 'reload'> }) {
  const button = useRef<HTMLButtonElement>(null);
  const asked = useRef(false);
  useEffect(() => {
    if (loading || !asked.current) return;
    asked.current = false;
    if (document.activeElement === document.body) button.current?.focus();
  }, [loading]);
  useEffect(() => () => {
    const heading = document.querySelector<HTMLElement>('main h2');
    if (asked.current && heading && document.activeElement === document.body) focusOn(heading);
  }, []);
  return <Button ref={button} size="xs" variant="default" loading={loading} onClick={() => { asked.current = true; void reload(); }}>{t('common.reload')}</Button>;
}
