import { useState } from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MantineProvider } from '@mantine/core';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ApiClient } from '../api';
import { enterText, lineEditorIn } from '../test/lines';
import { LinesField } from './LinesField';

// What the engine says of each text.
const answers = vi.fn();
const api = { request: async (path: string, init: RequestInit) => answers(path, JSON.parse(String(init.body)), init.signal) } as unknown as ApiClient;
const refused = (...lines: number[]) => ({ lines: lines.map((line) => ({ line, reason: { key: 'no.such.key', message: `Line ${line} is wrong.` } })) });

function Field({ start = '', lists = ['l1'], ...more }: { start?: string; lists?: string[]; error?: string; disabled?: boolean }) {
  const [value, setValue] = useState(start);
  return (
    <MantineProvider>
      <LinesField api={api} label="Content" description="One on each line." example="example.com" value={value} onChange={setValue} feed={{ id: 'f1', family: 'dns', content: 'domains' }} lists={lists} {...more} />
      <output>{value}</output>
    </MantineProvider>
  );
}
const marks = () => [...document.querySelectorAll('.cm-lintRange-error')].map((mark) => mark.textContent);

describe('the text of a Custom List', () => {
  beforeEach(() => { answers.mockReset(); answers.mockReturnValue(refused()); });

  it('marks the lines that a save would refuse, and says why', async () => {
    answers.mockImplementation((_path, { text }) => (text === 'a.example\nno such' ? refused(2) : refused()));
    const { container } = render(<Field start="a.example" />);
    const view = await lineEditorIn(container);
    enterText(view, 'a.example\nno such');
    expect(screen.getByRole('status')).toHaveTextContent('a.example no such');
    expect(await screen.findByText('Line 2 is wrong.')).toBeInTheDocument();
    expect(marks().join('')).toBe('no such');
    expect(answers).toHaveBeenLastCalledWith('/api/v1/pfblockerng/text-check', { id: 'f1', family: 'dns', content: 'domains', text: 'a.example\nno such', lists: ['l1'] }, expect.anything());
    enterText(view, 'a.example');
    await waitFor(() => expect(screen.queryByText('Line 2 is wrong.')).toBeNull());
    expect(marks()).toEqual([]);
  });

  it('checks the same text again for other groups', async () => {
    answers.mockImplementation((_path, { lists }) => (lists.includes('l2') ? refused(1) : refused()));
    const { container, rerender } = render(<Field start="||*.ads.example^" />);
    await lineEditorIn(container);
    await waitFor(() => expect(answers).toHaveBeenCalledTimes(1));
    rerender(<Field lists={['l1', 'l2']} />);
    expect(await screen.findByText('Line 1 is wrong.')).toBeInTheDocument();
  });

  // The clock is moved past the pause after which a text is checked.
  const pause = () => act(() => vi.advanceTimersByTimeAsync(10_000));

  it('marks nothing without an answer', async () => {
    vi.useFakeTimers();
    answers.mockReturnValueOnce(refused(1)).mockRejectedValue(new Error('no answer'));
    const { container } = render(<Field start="no such" />);
    const view = await lineEditorIn(container);
    await pause();
    expect(marks()).toEqual(['no such']);
    enterText(view, 'no such either');
    await pause();
    expect(answers).toHaveBeenCalledTimes(2);
    expect(marks()).toEqual([]);
    expect(container.querySelector('.error-text')).toBeNull();
  });

  it('takes no answer about a text that is not there any more, nor about other groups', async () => {
    vi.useFakeTimers();
    const waiting: Array<(answer: object) => void> = [];
    answers.mockImplementation(() => new Promise((resolve) => { waiting.push(resolve); }));
    const { container, rerender } = render(<Field start="no such" />);
    const view = await lineEditorIn(container);
    await pause();
    enterText(view, '');
    expect(answers.mock.calls[0]![2].aborted).toBe(true);
    await act(async () => waiting[0]!(refused(1)));
    expect(screen.queryByText('Line 1 is wrong.')).toBeNull();

    enterText(view, '0.0.0.0/1');
    await pause();
    rerender(<Field lists={[]} />);
    await pause();
    expect(waiting).toHaveLength(3);
    await act(async () => waiting[2]!(refused()));
    await act(async () => waiting[1]!(refused(1)));
    expect(marks()).toEqual([]);
    expect(screen.queryByText('Line 1 is wrong.')).toBeNull();
  });

  it('marks nothing in a new text from the answer about the text before', async () => {
    vi.useFakeTimers();
    let answer: (found: object) => void = () => {};
    answers.mockReturnValueOnce(refused(1)).mockReturnValueOnce(new Promise((resolve) => { answer = resolve; })).mockReturnValue(new Promise(() => {}));
    const { container, rerender } = render(<Field start="0.0.0.0/1" />);
    const view = await lineEditorIn(container);
    await pause();
    expect(marks()).toEqual(['0.0.0.0/1']);
    enterText(view, 'a');
    await pause();
    rerender(<Field lists={[]} />);
    await pause();
    expect(answers).toHaveBeenCalledTimes(3);
    await act(async () => answer(refused(1)));
    expect(marks()).toEqual([]);
  });

  it('leaves a very long text to the save', async () => {
    vi.useFakeTimers();
    const { container } = render(<Field start={'ü'.repeat(128 * 1024 + 1)} />);
    const view = await lineEditorIn(container);
    await pause();
    expect(answers).not.toHaveBeenCalled();
    enterText(view, 'ü'.repeat(128 * 1024));
    await pause();
    expect(answers).toHaveBeenCalledTimes(1);
  });

  it('says what a save said, but not what the lines say already', async () => {
    answers.mockReturnValue(refused(1, 2));
    const { container, rerender } = render(<Field start={'x\nx'} error="Line 1 is wrong. Line 2 is wrong." />);
    await lineEditorIn(container);
    await screen.findByText('Line 2 is wrong.');
    expect(screen.queryByText('Line 1 is wrong. Line 2 is wrong.')).toBeNull();
    rerender(<Field error="The text is too long." />);
    expect(screen.getByText('The text is too long.')).toBeInTheDocument();
    expect(screen.getByRole('textbox')).toHaveAccessibleDescription(/The text is too long\./);
  });

  it('takes no text while a save runs, also when it is loaded only then', async () => {
    const early = render(<Field start="a.example" disabled />);
    await lineEditorIn(early.container);
    expect(early.container.querySelector('.cm-content')).toHaveAttribute('contenteditable', 'false');
    early.unmount();
    const { container, rerender } = render(<Field start="a.example" />);
    await lineEditorIn(container);
    rerender(<Field disabled />);
    expect(container.querySelector('.cm-content')).toHaveAttribute('contenteditable', 'false');
    rerender(<Field />);
    expect(container.querySelector('.cm-content')).toHaveAttribute('contenteditable', 'true');
  });

  it('says five messages, and that there are more', async () => {
    answers.mockReturnValue(refused(1, 2, 3, 4, 5, 6));
    render(<Field start={'x\nx\nx\nx\nx\nx'} />);
    expect(await screen.findByText('More lines are wrong. The list marks up to 20 at a time.')).toBeInTheDocument();
    expect(screen.getByText('Line 5 is wrong.')).toBeInTheDocument();
    expect(screen.queryByText('Line 6 is wrong.')).toBeNull();
  });

  it('has the name of its label, which puts the cursor into it', async () => {
    const { container } = render(<Field />);
    await lineEditorIn(container);
    fireEvent.click(screen.getByText('Content'));
    expect(screen.getByRole('textbox', { name: /^Content/ })).toHaveFocus();
  });
});
