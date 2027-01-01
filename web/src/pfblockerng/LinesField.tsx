import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Input, List, Text, Textarea } from '@mantine/core';
import type { ApiClient } from '../api';
import { engineText, t } from '../i18n';
import type { PfbContent, PfbFeed } from '../pfblockerng';
import { checkText, maxCheckedText } from './dnsApi';
import type { LineEditor, WrongLine } from './lineEditor';

// How many messages stand below the field; each wrong line has its own in the editor.
const maxShown = 5;

interface LinesFieldProps {
  api: ApiClient;
  label: string;
  description: string;
  example: string;
  error?: ReactNode;
  value: string;
  onChange(text: string): void;
  // What the check depends on besides the text: the feed, and the saved groups that hold it.
  feed: { id: string; family: PfbFeed['family']; content?: PfbContent };
  lists: string[];
  readOnly?: boolean;
  // While a save runs.
  disabled?: boolean;
}

// LinesField is the text of a Custom List, whose wrong lines are marked while one types, with the messages of a save. Until
// the editor is loaded, and where it cannot be, it is a plain text field, which the save checks as well.
export function LinesField({ api, label, description, example, error, value, onChange, feed, lists, readOnly = false, disabled = false }: LinesFieldProps) {
  const [module, setModule] = useState<typeof import('./lineEditor') | 'loading' | 'failed'>('loading');
  const [wrong, setWrong] = useState<WrongLine[]>([]);
  const id = useId();
  const parent = useRef<HTMLDivElement>(null);
  const editor = useRef<LineEditor>(null);
  const now = { value, onChange, example, feed, lists, invalid: Boolean(error) };
  const latest = useRef(now);
  useEffect(() => { latest.current = now; });

  useEffect(() => {
    if (readOnly) return;
    let gone = false;
    import('./lineEditor').then((loaded) => { if (!gone) setModule(loaded); }, () => { if (!gone) setModule('failed'); });
    return () => { gone = true; };
  }, [readOnly]);

  const ready = typeof module === 'object' && !readOnly;
  useEffect(() => {
    if (!ready || !parent.current) return;
    let asked = new AbortController();
    const made = module.createLineEditor({
      parent: parent.current, text: latest.current.value, content: feed.content, placeholder: latest.current.example,
      attributes: () => ({ 'aria-labelledby': `${id}-label`, 'aria-describedby': `${id}-help ${id}-error ${id}-wrong`, 'aria-required': 'true', spellcheck: 'false', autocapitalize: 'off', autocorrect: 'off', ...(latest.current.invalid ? { 'aria-invalid': 'true' } : {}) }),
      onChange: (text) => {
        asked.abort();
        latest.current.onChange(text);
      },
      check: async (text) => {
        asked.abort();
        const mine = asked = new AbortController();
        // A check that gives no answer marks nothing: the save checks the text again.
        const found = text === '' || new Blob([text]).size > maxCheckedText ? [] : await checkText(api, { ...latest.current.feed, text, lists: latest.current.lists }, mine.signal).catch(() => []);
        if (mine.signal.aborted) return undefined;
        const lines = found.flatMap((l) => (l?.reason ? [{ line: l.line, message: engineText(l.reason) }] : []));
        setWrong(lines);
        return lines;
      },
    });
    editor.current = made;
    return () => {
      asked.abort();
      setWrong([]);
      editor.current = null;
      made.destroy();
    };
  }, [ready, module, feed.content, api, id]);

  const grouped = lists.join();
  useEffect(() => { editor.current?.check(); }, [grouped]);
  useEffect(() => { editor.current?.refresh(); }, [error]);
  useEffect(() => { editor.current?.disable(disabled); }, [disabled, ready]);
  // What a save said is not said twice.
  const said = typeof error === 'string' && wrong.length > 0 && wrong.reduce((rest, { message }) => rest.replace(message, ''), error).trim() === '';

  if (!ready) {
    return (
      <Textarea label={label} description={description} required classNames={{ input: 'mono-input' }} autosize minRows={6} maxRows={20} spellCheck={false} readOnly={readOnly || module === 'loading'}
        placeholder={example} value={value} error={error} onChange={(e) => onChange(e.currentTarget.value)} />
    );
  }
  return (
    <Input.Wrapper label={label} description={description} required error={said ? true : error} labelElement="div" labelProps={{ id: `${id}-label`, onClick: () => editor.current?.view.focus() }} descriptionProps={{ id: `${id}-help` }} errorProps={{ id: `${id}-error` }}>
      <div ref={parent} className="line-editor" data-error={Boolean(error) || undefined} />
      <div id={`${id}-wrong`} aria-live="polite">
        {wrong.length > 0 && (
          <List size="sm" mt={4} listStyleType="none" className="error-text">
            {wrong.slice(0, maxShown).map(({ line, message }) => <List.Item key={line}>{message}</List.Item>)}
            {wrong.length > maxShown && <List.Item><Text size="sm" c="dimmed">{t('pfb.feed.text.moreWrong')}</Text></List.Item>}
          </List>
        )}
      </div>
    </Input.Wrapper>
  );
}
