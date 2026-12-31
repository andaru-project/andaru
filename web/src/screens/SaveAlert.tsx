import { Alert, type AlertProps } from '@mantine/core';
import type { Ref } from 'react';
import { t } from '../i18n';

// SaveAlert says that a change was not saved, and why. When the answer was lost, saveFailure's text for that says so, and
// the title does not claim more: the change may have been saved.
export function SaveAlert({ title, children, ...props }: Omit<AlertProps, 'children'> & { children: string; ref?: Ref<HTMLDivElement> }) {
  const lost = children === t('api.saveLost.text');
  return <Alert color={lost ? 'yellow' : 'red'} role="alert" title={lost ? t('api.saveLost') : title} {...props}>{children}</Alert>;
}
