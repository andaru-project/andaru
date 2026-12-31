import { Button, type ButtonProps } from '@mantine/core';
import { useEffect, useRef } from 'react';
import { focusOn } from '../focusOn';
import { t } from '../i18n';

// ReloadButton stands in a message that asks for another read, such as one about a read that failed. While it reads it is
// disabled, which can cost it the focus, and once the read succeeds it is mostly gone, with its message: the focus then
// goes to the heading of the page, or of the dialog it was in, unless the person took it elsewhere.
export function ReloadButton({ resource: { loading, reload }, children = t('common.reload'), ...props }: { resource: { loading: boolean; reload(): unknown } } & ButtonProps) {
  const button = useRef<HTMLButtonElement>(null);
  const asked = useRef(false);
  useEffect(() => {
    if (loading || !asked.current) return;
    asked.current = false;
    if (document.activeElement === document.body) button.current?.focus();
  }, [loading]);
  useEffect(() => {
    const page = window.location.pathname;
    const place = button.current?.closest('[role="dialog"]') ?? document.querySelector('main');
    return () => {
      const heading = place?.querySelector<HTMLElement>('h2');
      // Another page has a focus of its own, or none after going back.
      if (asked.current && heading && window.location.pathname === page && document.activeElement === document.body) focusOn(heading);
    };
  }, []);
  return <Button size="xs" variant="default" {...props} ref={button} loading={loading} onClick={() => { asked.current = true; void reload(); }}>{children}</Button>;
}
