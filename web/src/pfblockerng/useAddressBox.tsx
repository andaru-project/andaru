import { Anchor } from '@mantine/core';
import { useState, type ReactNode } from 'react';
import type { ApiClient } from '../api';
import { AddressBox } from './AddressBox';

// useAddressBox gives a page one box, and a function that makes an address a button that opens it, or leaves it a text while
// offered is false. text is what the page writes for the address, such as with its port.
export function useAddressBox(api: ApiClient, offered: boolean, onSessionLost: () => void) {
  const [address, setAddress] = useState('');
  const [opened, setOpened] = useState(false);
  return {
    box: <AddressBox api={api} address={address} opened={opened} onClose={() => setOpened(false)} onSessionLost={onSessionLost} />,
    ask: (of: string, text: ReactNode = of, label?: string): ReactNode => (offered ? <Anchor component="button" type="button" inherit ta="start" aria-haspopup="dialog" aria-label={label} onClick={() => { setAddress(of); setOpened(true); }}>{text}</Anchor> : text),
  };
}
