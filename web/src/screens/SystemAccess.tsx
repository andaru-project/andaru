import { Badge, Button, Group, Modal, Stack, Text } from '@mantine/core';

// SystemAccessBadge marks an add-on that runs with system access. Only its details page gives the reason.
export function SystemAccessBadge() {
  return <Badge color="violet" variant="light">Runs with system access</Badge>;
}

interface ConfirmSystemAccessModalProps {
  opened: boolean;
  name: string;
  // update is a reviewed update that newly runs with system access, rather than an install.
  update: boolean;
  onClose(): void;
  onConfirm(): void;
}

export function ConfirmSystemAccessModal({ opened, name, update, onClose, onConfirm }: ConfirmSystemAccessModalProps) {
  return (
    <Modal
      opened={opened}
      onClose={onClose}
      title={update ? `Update ${name}` : `Install ${name}`}
      centered
      lockScroll={false}
      closeButtonProps={{ 'aria-label': 'Close' }}
    >
      <Stack>
        <Group>
          <SystemAccessBadge />
        </Group>
        <Text size="sm">
          {update ? `This version of ${name} runs with system access.` : `${name} runs with system access.`}
        </Text>
        <Group justify="flex-end" gap="xs">
          <Button variant="default" onClick={onClose}>Cancel</Button>
          <Button onClick={onConfirm}>{update ? 'Save update' : 'Install and save'}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}
