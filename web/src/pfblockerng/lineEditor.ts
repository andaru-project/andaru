import { defaultKeymap, history, historyKeymap } from '@codemirror/commands';
import { StreamLanguage, syntaxHighlighting, type StringStream } from '@codemirror/language';
import { linter, lintGutter, nextDiagnostic, type Diagnostic } from '@codemirror/lint';
import { Compartment, EditorState, StateEffect, type Text } from '@codemirror/state';
import { drawSelection, EditorView, keymap, lineNumbers, placeholder } from '@codemirror/view';
import { tagHighlighter, tags } from '@lezer/highlight';
import { getNonce } from 'get-nonce';
import type { PfbContent } from '../pfblockerng';

// The editor of a Custom List: its parts in colours, and the lines that a save would refuse marked. Display only: whether a
// line is valid is the engine's to say. LinesField loads it when one is opened.

export interface WrongLine { line: number; message: string }

const MARK = 'keyword';
const NAME = 'variableName';
const OPTIONS = 'number';
const REGEX = 'string';
const COMMENT = 'comment';
// A whole line that is no entry: a comment, or the [header] of an Adblock list, which an IPv6 address in brackets is not.
const commentLine = /^(?:#|!|\/\/|\[(?![0-9a-f.]*:[0-9a-f:.]*\]).*\]\s*$)/i;

// A list of domains has plain names, names with a leading dot, Adblock rules and comments, mixed in any order. As in
// pfBlockerNG's own editor (tools/webassets/domain-list-language.js there).
function domainToken(stream: StringStream): string | null {
  const before = stream.string.slice(0, stream.pos);
  const start = before.trim() === '';
  if (stream.eatSpace()) return null;
  if (start ? stream.match(commentLine, false) : stream.peek() === '#' && /\s$/.test(before)) {
    stream.skipToEnd();
    return COMMENT;
  }
  if (start && stream.match('@@')) return MARK;
  const first = /^\s*(@@)?$/.test(before);
  if (first && stream.match(/^\/.+?\/(?=(\$\S*)?(\s+#.*|\s*)$)/)) return REGEX;
  if (stream.match(/^\$\S*/)) return OPTIONS;
  if (stream.match(first ? /^[|^*.]+/ : /^[|^*]+/)) return MARK;
  if (!stream.match(/^[^\s|^*$]+/)) stream.next();
  return NAME;
}

// In the other lists the first # begins a comment, in a regular expression one without a backslash before it, and the rest is
// the entry.
const entryToken = (entry: string, text: RegExp) => (stream: StringStream): string | null => {
  if (stream.eatSpace()) return null;
  if (stream.match(text)) return entry;
  stream.skipToEnd();
  return COMMENT;
};

// Longer lines have no colours: no entry is as long, and the patterns take ever longer with the length.
const maxColoured = 2000;
const upToLength = (token: (stream: StringStream) => string | null) => (stream: StringStream): string | null => {
  if (stream.string.length <= maxColoured) return token(stream);
  stream.skipToEnd();
  return null;
};

const languages = {
  domains: StreamLanguage.define({ token: upToLength(domainToken) }),
  regex: StreamLanguage.define({ token: upToLength(entryToken(REGEX, /^(?:\\.|[^\s#\\]|\\$)+/)) }),
  tlds: StreamLanguage.define({ token: upToLength(entryToken(NAME, /^[^\s#]+/)) }),
};
export const languageOf = (content: PfbContent | undefined) => languages[content ?? 'tlds'];

// The colours are in styles.css, for the light and the dark scheme.
export const partClasses = tagHighlighter([
  { tag: tags.keyword, class: 'line-mark' }, { tag: tags.variableName, class: 'line-name' }, { tag: tags.number, class: 'line-options' }, { tag: tags.string, class: 'line-regex' }, { tag: tags.comment, class: 'line-comment' },
]);

const checkAgain = StateEffect.define<null>();
// How long typing has to pause before the text is checked.
const checkDelay = 600;

interface LineEditorOptions {
  parent: HTMLElement;
  text: string;
  content: PfbContent | undefined;
  placeholder: string;
  // The attributes of the element that takes the text.
  attributes(): Record<string, string>;
  onChange(text: string): void;
  // check are the wrong lines, or nothing when another check has taken its place.
  check(text: string): Promise<WrongLine[] | undefined>;
}

export interface LineEditor {
  view: EditorView;
  // check has the same text checked again, after a change of what else the check depends on.
  check(): void;
  // disable takes the text as it is, while a save runs.
  disable(disabled: boolean): void;
  // refresh takes over the attributes as they are now.
  refresh(): void;
  destroy(): void;
}

export function createLineEditor({ parent, text, content, placeholder: example, attributes, onChange, check }: LineEditorOptions): LineEditor {
  const editable = new Compartment();
  // The marks, and the text that they are of: another text has other lines.
  let marked: { doc?: Text; lines: Diagnostic[] } = { lines: [] };
  const view = new EditorView({
    parent,
    state: EditorState.create({
      doc: text,
      extensions: [
        EditorView.cspNonce.of(getNonce() ?? ''),
        history(), drawSelection(), lineNumbers(), placeholder(example), keymap.of([...defaultKeymap, ...historyKeymap, { key: 'F8', run: nextDiagnostic }]), editable.of(EditorView.editable.of(true)),
        languageOf(content), syntaxHighlighting(partClasses),
        EditorView.contentAttributes.of(attributes),
        EditorView.updateListener.of((update) => { if (update.docChanged) onChange(update.state.doc.toString()); }),
        lintGutter(),
        linter(async ({ state: { doc } }) => {
          const found = await check(doc.toString());
          if (found) {
            const lines = found.filter(({ line }) => line >= 1 && line <= doc.lines).map(({ line, message }) => {
              const { from, to } = doc.line(line);
              return { from, to, severity: 'error' as const, message };
            });
            marked = { doc, lines };
          }
          return marked.doc === doc ? marked.lines : [];
        }, { delay: checkDelay, needsRefresh: (update) => update.transactions.some((tr) => tr.effects.some((e) => e.is(checkAgain))) }),
      ],
    }),
  });
  return { view, check: () => view.dispatch({ effects: checkAgain.of(null) }), disable: (disabled) => view.dispatch({ effects: editable.reconfigure(EditorView.editable.of(!disabled)) }), refresh: () => view.dispatch({}), destroy: () => view.destroy() };
}
