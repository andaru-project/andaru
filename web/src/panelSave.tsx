import { Alert } from '@mantine/core';
import { useEffect, useRef, useState } from 'react';
import { ApiClient, ApiError, fieldErrors, saveFailure } from './api';
import { t } from './i18n';
import { useFocusRefused } from './pfbSettingsForm';

// What every panel tells the page: a save that is done, one that was refused (what is saved may have changed meanwhile),
// and the refusal of a save whose panel is closed.
export interface PanelProps { api: ApiClient; onClose(): void; onSaved(message: string): void; onRefused(): void; onAbandoned(message: string): void; onSessionLost(): void }

// usePanelSave runs a save and closes its panel: a refusal goes beside the fields it names, the rest above the form.
export function usePanelSave(field: RegExp, noun: string | ((error: unknown) => string), { onClose, onSaved, onRefused, onAbandoned, onSessionLost }: PanelProps) {
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const [refusals, setRefusals] = useState(0);
  useFocusRefused(form, refusals);
  // Closing the panel during a save does not stop the save: an answer after that closes no other panel.
  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  const what = (error: unknown) => (typeof noun === 'string' ? noun : noun(error));
  async function save(run: () => Promise<unknown>, message: string) {
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      await run();
      if (open.current) onClose();
      onSaved(message);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      onRefused();
      if (!open.current) return onAbandoned(saveFailure(error, new Map(), what(error)));
      const fields = fieldErrors(error, field);
      setErrors(fields);
      setFailure(saveFailure(error, fields, what(error)));
      setBusy(false);
      setRefusals((count) => count + 1);
    }
  }
  const refuse = (next: Map<string, string>) => { setErrors(next); setFailure(''); setRefusals((count) => count + 1); };
  const alert = failure && <Alert color="red" role="alert" title={t('common.notSaved')}>{failure}</Alert>;
  return { form, errors, alert, busy, save, refuse, setErrors };
}
