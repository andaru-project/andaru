// SPDX-License-Identifier: AGPL-3.0-or-later
import { Text } from '@mantine/core';

// An interface as the user named its link, with the system's name for it dimmed beside it when the two
// differ; names maps the system's names to the user's.
export function InterfaceName({ device, names }: { device: string; names: Map<string, string> }) {
  const name = names.get(device);
  if (!name || name === device) return <Text ff="monospace" fw={600}>{device}</Text>;
  return (
    <>
      <Text fw={600} style={{ overflowWrap: 'anywhere' }}>{name}</Text>
      <Text ff="monospace" size="xs" c="dimmed">{device}</Text>
    </>
  );
}
