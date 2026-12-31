import { Alert, type AlertProps } from '@mantine/core';
import type { Ref } from 'react';
import { t } from '../i18n';

// SaveAlert says that a change was not made, and why. When the answer was lost, the text of saveFailure or actionFailure
// says so, and the title does not claim more: the change may have been made.
export function SaveAlert({ title, children, ...props }: Omit<AlertProps, 'children'> & { children: string; ref?: Ref<HTMLDivElement> }) {
  const lost = children === t('api.saveLost.text') ? t('api.saveLost') : children === t('api.actionLost.text') ? t('api.actionLost') : undefined;
  return <Alert color={lost ? 'yellow' : 'red'} role="alert" title={lost ?? title} {...props}>{children}</Alert>;
}
