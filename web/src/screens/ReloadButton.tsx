import { Button, type ButtonProps } from '@mantine/core';
import { useEffect, useLayoutEffect, useRef } from 'react';
import { focusOn } from '../focusOn';
import { t } from '../i18n';

// ReloadButton stands in a message that asks for another read, such as one about a read that failed. While it reads it is
// disabled, which can cost it the focus, and once the read succeeds it is mostly gone, with its message: the focus then
// goes to the heading of the page, or of the dialog it was in, unless the person took it elsewhere. So it does when a read
// that nobody asked for succeeds while the button has the focus.
export function ReloadButton({ resource: { loading, reload }, children = t('common.reload'), ...props }: { resource: { loading: boolean; reload(): unknown } } & ButtonProps) {
  const button = useRef<HTMLButtonElement>(null);
  const asked = useRef(false);
  // Where it was last used: a notice above the pages stays when the page changes.
  const page = useRef('');
  const used = () => { page.current = window.location.pathname; };
  useEffect(() => {
    if (loading || !asked.current) return;
    asked.current = false;
    if (document.activeElement === document.body) button.current?.focus();
  }, [loading]);
  // While it is taken off the page it still has the focus; right after, nothing tells who had it.
  useLayoutEffect(() => () => { asked.current ||= document.activeElement === button.current; }, []);
  useEffect(() => {
    const place = button.current?.closest('[role="dialog"]') ?? document.querySelector('main');
    return () => {
      // A page that is still being read has only the headings of its parts.
      const heading = place?.querySelector<HTMLElement>('h2') ?? place?.querySelector<HTMLElement>('h3');
      // Another page has a focus of its own, or none after going back.
      if (asked.current && heading && window.location.pathname === page.current && document.activeElement === document.body) focusOn(heading);
    };
  }, []);
  return <Button size="xs" variant="default" {...props} ref={button} loading={loading} onFocus={used} onClick={() => { used(); asked.current = true; void reload(); }}>{children}</Button>;
}
