import { useState } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MantineProvider } from '@mantine/core';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ApiClient } from '../api';
import { enterText, lineEditorIn } from '../test/lines';
import { LinesField } from './LinesField';

// What the engine says of each text.
const answers = vi.fn();
const api = { request: async (path: string, init: RequestInit) => answers(path, JSON.parse(String(init.body))) } as unknown as ApiClient;
const refused = (...lines: number[]) => ({ lines: lines.map((line) => ({ line, reason: { key: 'no.such.key', message: `Line ${line} is wrong.` } })) });

function Field({ start = '', lists = ['l1'] }: { start?: string; lists?: string[] }) {
  const [value, setValue] = useState(start);
  return (
    <MantineProvider>
      <LinesField api={api} label="Content" description="One on each line." example="example.com" value={value} onChange={setValue} feed={{ id: 'f1', family: 'dns', content: 'domains' }} lists={lists} />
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
    expect(answers).toHaveBeenLastCalledWith('/api/v1/pfblockerng/text-check', { id: 'f1', family: 'dns', content: 'domains', text: 'a.example\nno such', lists: ['l1'] });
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

  it('marks nothing without an answer, nor a line that the text does not have', async () => {
    answers.mockRejectedValueOnce(new Error('no answer')).mockReturnValue(refused(7));
    const { container } = render(<Field start="no such" />);
    const view = await lineEditorIn(container);
    await waitFor(() => expect(answers).toHaveBeenCalledTimes(1));
    enterText(view, 'no such either');
    expect(await screen.findByText('Line 7 is wrong.')).toBeInTheDocument();
    expect(marks()).toEqual([]);
  });

  it('leaves a very long text to the save', async () => {
    const { container } = render(<Field start={'ü'.repeat(128 * 1024 + 1)} />);
    const view = await lineEditorIn(container);
    enterText(view, 'ü');
    await waitFor(() => expect(answers).toHaveBeenCalledTimes(1));
    expect(answers.mock.calls[0]![1].text).toBe('ü');
  });

  it('says five messages, and that there are more', async () => {
    answers.mockReturnValue(refused(1, 2, 3, 4, 5, 6));
    render(<Field start={'x\nx\nx\nx\nx\nx'} />);
    expect(await screen.findByText('More lines are wrong. They are marked in the list.')).toBeInTheDocument();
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
