import { act } from '@testing-library/react';
import { EditorView } from '@codemirror/view';
import { vi } from 'vitest';

// lineEditorIn is the editor of a Custom List in a form, once it is loaded.
export const lineEditorIn = (form: HTMLElement) => vi.waitFor(() => {
  const view = EditorView.findFromDOM(form);
  if (!view) throw new Error('no editor of a Custom List yet');
  return view;
});

// enterText puts text in the place of what the editor has.
export const enterText = (view: EditorView, text: string) => act(() => view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } }));
