import { Text } from '@mantine/core';
import { Fragment } from 'react';

// Lets a long address break after its colons, in a place with the class `address`.
export function Breakable({ text }: { text: string }) {
  return text.split(':').map((group, index, groups) => <Fragment key={index}>{group}{index < groups.length - 1 && <>:<wbr /></>}</Fragment>);
}

// An address or prefix in monospace that breaks, when it must, only after a colon or before its length: never
// in the middle of a group, where a broken line reads as two addresses or is copied wrong.
export function Address({ value, size = 'sm', span = false }: { value: string; size?: 'xs' | 'sm'; span?: boolean }) {
  const [address, length] = value.split('/');
  return (
    <Text span={span} className="address" ff="monospace" size={size}>
      <Breakable text={address} />
      {length !== undefined && <><wbr />/{length}</>}
    </Text>
  );
}
