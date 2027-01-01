import { useEffect, useRef, useState, type FormEvent, type RefObject } from 'react';
import { ApiClient, ApiError, saveFailure } from './api';
import { t } from './i18n';
import { settingsErrors, settingsPayload, type PfbIPSettings, type PfbIPSettingsWrite } from './pfblockerng';
import type { SavedObject } from './types';

// The saved settings of all lists as one read gave them, with the read's place in the order of reads.
export interface LoadedSettings<S = PfbIPSettings> { saved: SavedObject<S> | null; seq: number }

// A form on one of several tabs: whether its tab is shown, and what hears that a refusal stands in it, or no longer.
export interface FormOnTab { shown: boolean; onRefused(refused: boolean): void }

// useFocusRefused brings the first refused field of a form into view and focuses it, each time tick grows; with no field
// refused, it brings the first alert into view (the failure above the form, or one beside a control). When that happens
// while the form is not shown, the alert comes into view once it is, and the focus stays where the person has it.
export function useFocusRefused(formRef: RefObject<HTMLElement | null>, tick: number, shown = true) {
  const handled = useRef(0);
  const missed = useRef(0);
  useEffect(() => {
    if (tick === handled.current) return;
    if (!shown) {
      missed.current = tick;
      return;
    }
    handled.current = tick;
    const form = formRef.current;
    if (missed.current === tick) {
      form?.querySelector('[role="alert"]')?.scrollIntoView?.({ block: 'nearest' });
      return;
    }
    const field = form?.querySelector<HTMLElement>('[aria-invalid="true"]');
    (field ?? form?.querySelector<HTMLElement>('[role="alert"]'))?.scrollIntoView?.({ block: 'center' });
    field?.focus();
  }, [formRef, tick, shown]);
}

type FormOf<S, D> = Partial<FormOnTab> & {
  loaded: LoadedSettings<S>; readSeq: RefObject<number>; draftOf(s: S | null): D; onSaved(answer: LoadedSettings<S>): void; onConflict(): void; onSessionLost(): void;
};

// usePfbSettingsForm edits part of the settings of all IP lists.
export const usePfbSettingsForm = <D,>({ api, ...form }: FormOf<PfbIPSettings, D> & { api: ApiClient }) => useSettingsForm<PfbIPSettings, PfbIPSettingsWrite, D>({
  ...form, save: (base, changes, version) => api.savePfbSettings(settingsPayload(base, changes), version), errorsOf: settingsErrors,
});

// useSettingsForm edits part of pfBlockerNG's settings: General and IP › General each show some of the same object. Edits
// survive a read and a refused save; what a save answered stands until a read made after it supersedes it, and onSaved
// gets it with the place of the last read before it, so a form shown before that read lands starts from it too. A change
// elsewhere counts as one only when it changes what draftOf gives: a save writes the rest as it was last read. So draftOf
// has to give all that the form saves, also which secret is stored.
export function useSettingsForm<S, W, D>({ loaded, readSeq, draftOf, save, errorsOf, shown, onRefused, onSaved, onConflict, onSessionLost }: FormOf<S, D> & {
  // save writes the settings that the draft started from, but for the changes.
  save(base: S | null, changes: Partial<W>, version: string): Promise<SavedObject<S>>; errorsOf(error: unknown): Map<string, string>;
}) {
  const [seen, setSeen] = useState(loaded);
  const [savedOverride, setSavedOverride] = useState<{ value: SavedObject<S>; afterSeq: number }>();
  const [draft, setDraft] = useState(() => draftOf(loaded.saved?.value ?? null));
  const [base, setBase] = useState(loaded.saved); // what the draft started from
  const [dirty, setDirty] = useState(false);
  const [errors, setErrors] = useState(new Map<string, string>());
  const [failure, setFailure] = useState('');
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const [focusTick, setFocusTick] = useState(0);
  const refused = errors.size > 0 || failure !== '';
  // A refusal stands until the next save is answered.
  useEffect(() => { if (!busy) onRefused?.(refused); }, [busy, onRefused, refused]);

  if (loaded !== seen && !busy) {
    setSeen(loaded);
    if (!savedOverride || loaded.seq > savedOverride.afterSeq) {
      if (savedOverride) setSavedOverride(undefined);
      const shown = (s: SavedObject<S> | null) => JSON.stringify(draftOf(s?.value ?? null));
      const same = shown(loaded.saved) === shown(base);
      if (!dirty) setDraft(draftOf(loaded.saved?.value ?? null));
      if (!dirty || same) setBase(loaded.saved);
      if (!same) setDone(false); // "Saved" is about other values than the form now shows
    }
  }
  const current = savedOverride ? savedOverride.value : loaded.saved;
  const saved = current?.value ?? null;
  const baseVersion = base?.version ?? '0';

  const patch = (change: Partial<D>) => {
    setDraft((d) => ({ ...d, ...change }));
    setDirty(true);
    setDone(false);
  };
  const reset = () => {
    setDraft(draftOf(saved));
    setBase(current);
    setDirty(false);
    setErrors(new Map());
    setFailure('');
  };
  const refuse = (found: Map<string, string>) => {
    setErrors(found);
    setFailure('');
    setFocusTick((n) => n + 1);
  };

  // submit saves the settings as saved but for change, unless check finds something to refuse first.
  async function submit(event: FormEvent, check: () => Map<string, string>, change: () => Partial<W>) {
    event.preventDefault();
    if (busy) return;
    const found = check();
    if (found.size > 0) return refuse(found);
    const changes = change();
    setBusy(true);
    setErrors(new Map());
    setFailure('');
    try {
      // From base, not saved: its version belongs to these values, so a change made elsewhere is refused, not undone.
      const result = await save(base?.value ?? null, changes, baseVersion);
      const afterSeq = readSeq.current ?? 0;
      // The parent reads again also when the form is gone, such as after a change of page.
      onSaved({ saved: result, seq: afterSeq });
      if (!mounted.current) return;
      setSavedOverride({ value: result, afterSeq });
      setDraft(draftOf(result.value));
      setBase(result);
      setDirty(false);
      setDone(true);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) return onSessionLost();
      // Read again, so the change made elsewhere shows and Reset can take it.
      if (error instanceof ApiError && error.status === 412) onConflict();
      if (!mounted.current) return;
      const fields = errorsOf(error);
      // A refusal of a setting the other form shows is said here, with its text: this form has no field for it.
      const shown = new Set(Object.keys(changes));
      const elsewhere = [...fields].filter(([k]) => k && !shown.has(k.split('/')[0]));
      if (elsewhere.length > 0) {
        for (const [k] of elsewhere) fields.delete(k);
        fields.set('', [fields.get(''), ...elsewhere.map(([, v]) => v)].filter(Boolean).join(' '));
      }
      setErrors(fields);
      setFailure(saveFailure(error, fields, t('pfb.settings.what'), 'reset'));
      setFocusTick((n) => n + 1); // a field, or the failure above the form
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  return {
    draft, patch, saved, err: (k: string) => errors.get(k), setErrors, submit,
    frame: { focusTick, shown, failure, done, busy, dirty, remoteChanged: dirty && (current?.version ?? '0') !== baseVersion, onDismiss: () => setDone(false), reset },
  };
}
