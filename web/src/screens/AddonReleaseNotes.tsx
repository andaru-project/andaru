import { Alert, Button, Loader, Modal } from '@mantine/core';
import { useRef, useState } from 'react';
import { AddonMarkdown } from '../addonMarkdown';
import { ApiClient, reportError } from '../api';

interface AddonReleaseNotesProps {
  api: ApiClient;
  slug: string;
  name: string;
  onSessionLost(): void;
}

// A button that fetches the add-on's catalog CHANGELOG.md only when clicked, then shows it in a modal.
export function AddonReleaseNotes({ api, slug, name, onSessionLost }: AddonReleaseNotesProps) {
  const [opened, setOpened] = useState(false);
  const [markdown, setMarkdown] = useState<string>();
  const [error, setError] = useState('');
  const loading = useRef(false);

  function open() {
    setOpened(true);
    if (markdown !== undefined || loading.current) return;
    loading.current = true;
    setError('');
    api.addonChangelog(slug).then(
      (notes) => setMarkdown(notes.markdown),
      (err: unknown) => reportError(err, onSessionLost, setError),
    ).finally(() => { loading.current = false; });
  }

  return (
    <>
      <Button size="xs" variant="subtle" onClick={open}>Release notes</Button>
      <Modal
        opened={opened}
        onClose={() => setOpened(false)}
        title={`${name} release notes`}
        size="lg"
        lockScroll={false}
        closeButtonProps={{ 'aria-label': 'Close' }}
      >
        {error ? <Alert color="red" role="alert">{error}</Alert>
          : markdown === undefined ? <Loader size="sm" aria-label="Loading release notes" />
          : <AddonMarkdown source={markdown} headings />}
      </Modal>
    </>
  );
}
