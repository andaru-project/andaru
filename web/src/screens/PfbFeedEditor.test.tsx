import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { useState, type ComponentProps } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import type { PfbCatalog } from '../pfbCatalog';
import type { PfbFeed, PfbIPList } from '../pfblockerng';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { render } from '../test/render';
import type { SavedObject } from '../types';
import { PfbFeedEditor } from './PfbFeedEditor';

const item = <T,>(value: T): SavedObject<T> => ({ value, version: '2' });
const key = { secret: 'pfb_credential_1', isSet: true, updatedAt: '2026-12-20T10:00:00Z', version: '1' };
const isc: PfbFeed = { id: 'id-isc', name: 'ISC_Block', family: 'ipv4', kind: 'download', state: 'enabled', update: { every: '1h' }, source: 'https://isc.sans.edu/block.txt', format: 'auto' };
const drop: PfbFeed = { ...isc, id: 'id-drop', name: 'drop', source: 'https://example.com/drop.txt' };
const list = (id: string, name: string, ...refs: string[]): PfbIPList => ({ id, name, enabled: true, family: 'ipv4', action: 'deny', inbound: {}, entries: refs.map((ref) => ({ kind: 'feed', ref, enabled: true })) });
const lists = [list('ipl_1', 'One', 'id-drop', 'id-isc'), list('ipl_2', 'Two', 'id-isc'), list('ipl_3', 'Three')].map(item);
const known = { ipv4: [{ name: 'PRI1', description: '', action: 'deny', every: '1h', feeds: [{ provider: 'ISC', variants: [{ id: 'id-isc', name: 'ISC_Block', source: 'https://isc.sans.edu/block.txt' }] }] }], ipv6: [], credentials: {} } as unknown as PfbCatalog;

// The catalog as the page has it: read, still being read, or not readable.
const read = (data?: PfbCatalog, error = '') => ({ data, error, loading: !data && !error, reload: vi.fn(() => Promise.resolve()) });
const catalog = read(known);

type Props = Partial<ComponentProps<typeof PfbFeedEditor>>;

async function renderEditor(props: Props = {}) {
  const api = new ApiClient('');
  api.setCSRFToken('csrf');
  const done = { onSaved: vi.fn(), onConflict: vi.fn(), onAdded: vi.fn(), onClose: vi.fn(), onSessionLost: vi.fn() };
  render(<PfbFeedEditor api={api} feed={drop} saved={item(drop)} feeds={[drop, isc].map(item)} lists={lists} catalog={catalog} scripts={[]} credentials={[]} {...done} {...props} />);
  const editor = within(screen.getByRole('dialog'));
  // The drawer focuses its first field once it is open; what a test does comes after.
  await waitFor(() => expect(editor.getByRole('textbox', { name: /^Name\s*\*?$/ })).toHaveFocus());
  return { ...done, editor };
}

// The operations of the change that the editor saves.
function saves(answer: () => Response = () => jsonResponse(200, { savedVersion: '9', results: [] }), extra: Record<string, unknown> = {}) {
  const operations: Array<{ op: string; id?: string; expectedVersion?: string; value: Record<string, unknown> }> = [];
  fetchRoutes({ 'POST /api/v1/config/changes': (init: RequestInit) => { operations.push(...JSON.parse(String(init.body)).operations); return answer(); }, ...extra } as Parameters<typeof fetchRoutes>[0]);
  return operations;
}
const refusal = (path: string, message: string) => () => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [{ path, message }] } });
const save = (editor: Awaited<ReturnType<typeof renderEditor>>['editor']) => fireEvent.click(editor.getByRole('button', { name: 'Save feed' }));

describe('PfbFeedEditor', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('puts a feed in one list and takes it out of another in one save', async () => {
    const operations = saves();
    const { editor, onSaved } = await renderEditor();
    fireEvent.click(editor.getByRole('combobox', { name: 'In lists' }));
    fireEvent.click(await screen.findByRole('option', { name: 'One' }));
    fireEvent.click(await screen.findByRole('option', { name: 'Three' }));
    save(editor);
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(operations.map((o) => [o.op, o.id])).toEqual([['replace', 'id-drop'], ['replace', 'ipl_1'], ['replace', 'ipl_3']]);
    expect(operations[0].value).not.toHaveProperty('id');
    expect(operations[1].value.entries).toEqual([{ kind: 'feed', ref: 'id-isc', enabled: true }]);
    expect(operations[1].value).not.toHaveProperty('id');
    expect(operations[2].value.entries).toEqual([{ kind: 'feed', ref: 'id-drop', enabled: true }]);
  });

  it('shows what the catalog says of its feed, and makes a version of one\'s own that takes its place in the lists', async () => {
    const operations = saves();
    vi.stubGlobal('crypto', { randomUUID: () => 'id-new' });
    const { editor, onSaved } = await renderEditor({ feed: isc, saved: item(isc) });
    expect(editor.getByRole('textbox', { name: 'Source' })).toHaveAttribute('readonly');
    expect(editor.queryByRole('combobox', { name: /^Format/ })).toBeNull();
    fireEvent.click(editor.getByRole('button', { name: 'Make my own version' }));
    expect(editor.getByText('Your own version of ISC_Block. It does not follow the catalog.')).toBeInTheDocument();
    expect(editor.getByRole('textbox', { name: /^Name/ })).toHaveValue('ISC_Block_2');
    fireEvent.change(editor.getByRole('textbox', { name: 'Source' }), { target: { value: 'https://mirror.example/block.txt' } });
    save(editor);
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith({ value: expect.objectContaining({ id: 'id-new' }), version: '9' }, 'id-isc'));
    expect(operations.map((o) => [o.op, o.id])).toEqual([['create', undefined], ['replace', 'ipl_1'], ['replace', 'ipl_2']]);
    expect(operations[0].value).toMatchObject({ id: 'id-new', catalogFeed: 'id-isc', source: 'https://mirror.example/block.txt' });
    expect(operations[1].value.entries).toEqual([{ kind: 'feed', ref: 'id-drop', enabled: true }, { kind: 'feed', ref: 'id-new', enabled: true }]);
  });

  // The editor on a page whose lists and catalog are read again while it is open.
  async function renderReread(first: Props, then: Props) {
    const done = { onSaved: vi.fn(), onConflict: vi.fn(), onAdded: vi.fn(), onClose: vi.fn(), onSessionLost: vi.fn() };
    const api = new ApiClient('');
    api.setCSRFToken('csrf');
    function Page() {
      const [props, setProps] = useState(first);
      return (
        <>
          <button onClick={() => setProps({ ...first, ...then })}>read again</button>
          <PfbFeedEditor api={api} feed={drop} saved={item(drop)} feeds={[drop, isc].map(item)} lists={lists} catalog={catalog} scripts={[]} credentials={[]} {...done} {...props} />
        </>
      );
    }
    render(<Page />);
    const editor = within(screen.getByRole('dialog'));
    await waitFor(() => expect(editor.getByRole('textbox', { name: /^Name\s*\*?$/ })).toHaveFocus());
    return { ...done, editor, readAgain: () => fireEvent.click(screen.getByRole('button', { name: 'read again', hidden: true })) };
  }

  it('saves the lists chosen as they were when it opened, and leaves alone what somebody else changed since', async () => {
    const operations = saves(() => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.', current: { kind: 'object', collection: 'pfblockerng.ipLists', id: 'ipl_3', version: '7' } } }));
    // Somebody else takes the feed out of One, puts it in Two, changes Three, and adds Four with the feed in it.
    const now = [list('ipl_1', 'One', 'id-isc'), list('ipl_2', 'Two', 'id-isc', 'id-drop'), list('ipl_3', 'Three', 'id-other'), list('ipl_4', 'Four', 'id-drop')].map((value) => ({ value, version: '7' }));
    const { editor, readAgain, onConflict } = await renderReread({}, { lists: now });
    fireEvent.click(editor.getByRole('combobox', { name: 'In lists' }));
    fireEvent.click(await screen.findByRole('option', { name: 'Three' }));
    readAgain();
    save(editor);
    const alert = await editor.findByRole('alert', { name: 'The feed was not saved' });
    expect(alert).toHaveTextContent('This list was changed by someone else');
    expect(onConflict).toHaveBeenCalled();
    expect(operations.map((o) => [o.op, o.id, o.expectedVersion])).toEqual([['replace', 'id-drop', '2'], ['replace', 'ipl_3', '2']]);
  });

  it('offers the lists as they were when it opened, not one added since that has the feed already', async () => {
    const { editor, readAgain } = await renderReread({}, { lists: [...lists, { value: list('ipl_4', 'Four', 'id-drop'), version: '7' }] });
    readAgain();
    fireEvent.click(editor.getByRole('combobox', { name: 'In lists' }));
    expect(await screen.findByRole('option', { name: 'Three' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Four' })).toBeNull();
  });

  it('takes what the catalog has now when that changes while it is open, but not in a version of one\'s own', async () => {
    const variant = { id: 'id-isc', name: 'ISC_Block', source: 'https://new.example/block.txt', script: 'ip_pre_new.star' };
    const newer = read({ ipv4: [{ name: 'PRI1', description: '', action: 'deny', feeds: [{ provider: 'ISC', variants: [variant] }] }], ipv6: [], credentials: {} });
    const operations = saves();
    const first = await renderReread({ feed: isc, saved: item(isc) }, { catalog: newer });
    fireEvent.change(first.editor.getByRole('textbox', { name: 'Description' }), { target: { value: 'mine' } });
    first.readAgain();
    expect(first.editor.getByRole('textbox', { name: 'Source' })).toHaveValue(variant.source);
    save(first.editor);
    await waitFor(() => expect(first.onSaved).toHaveBeenCalled());
    expect(operations[0].value).toMatchObject({ description: 'mine', source: variant.source, script: variant.script });
    cleanup();
    const second = await renderReread({ feed: isc, saved: item(isc) }, { catalog: newer });
    fireEvent.click(second.editor.getByRole('button', { name: 'Make my own version' }));
    second.readAgain();
    expect(second.editor.getByRole('textbox', { name: 'Source' })).toHaveValue(isc.source);
  });

  it('makes no version of one\'s own while a save runs', async () => {
    let answer: (response: Response) => void = () => {};
    fetchRoutes({ 'POST /api/v1/config/changes': () => new Promise<Response>((resolve) => { answer = resolve; }) } as unknown as Parameters<typeof fetchRoutes>[0]);
    const { editor, onSaved } = await renderEditor({ feed: isc, saved: item(isc) });
    save(editor);
    expect(editor.getByRole('button', { name: 'Make my own version' })).toBeDisabled();
    answer(jsonResponse(200, { savedVersion: '9', items: [] }));
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
  });

  // A saved feed of which only the catalog can tell whether it is one of its own.
  it.each([['is being read', read()], ['cannot be read', read(undefined, 'No catalog.')]])('fixes what a feed may take from the catalog while that %s, and keeps the rest open', async (_, missing) => {
    const operations = saves();
    const { editor, onSaved } = await renderEditor({ catalog: missing });
    expect(editor.getByText(/The catalog of known feeds is not read/)).toBeInTheDocument();
    expect(editor.getByRole('textbox', { name: 'Source' })).toHaveAttribute('readonly');
    expect(editor.queryByRole('switch', { name: /Sign in/ })).toBeNull();
    expect(editor.queryByRole('combobox', { name: /^(Format|Script|Credentials)/ })).toBeNull();
    expect(editor.queryByRole('button', { name: 'Make my own version' })).toBeNull();
    if (missing.error) {
      expect(editor.getByText(/No catalog\./)).toBeInTheDocument();
      fireEvent.click(editor.getByRole('button', { name: 'Try again' }));
      expect(missing.reload).toHaveBeenCalled();
    }
    fireEvent.change(editor.getByRole('textbox', { name: 'Description' }), { target: { value: 'mine' } });
    save(editor);
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(operations[0].value).toMatchObject({ description: 'mine', source: drop.source });
  });

  it('needs no catalog for a Custom Source, a version of one\'s own and a new feed', async () => {
    const version: PfbFeed = { ...drop, catalogFeed: 'id-isc' };
    const { editor } = await renderEditor({ catalog: read(), feed: version, saved: item(version) });
    expect(editor.getByRole('textbox', { name: 'Source' })).not.toHaveAttribute('readonly');
    expect(editor.queryByText(/The catalog of known feeds is not read/)).toBeNull();
  });

  it('takes what the catalog has once it arrives, and keeps the other edits', async () => {
    const operations = saves();
    const late = { ...isc, source: 'https://old.example/block.txt', script: 'ip_pre_old.star' };
    const api = new ApiClient('');
    api.setCSRFToken('csrf');
    const onSaved = vi.fn();
    function Page() {
      const [state, setState] = useState(read());
      return (
        <>
          <button onClick={() => setState(catalog)}>arrive</button>
          <PfbFeedEditor api={api} feed={late} saved={item(late)} feeds={[item(late)]} lists={[]} catalog={state} scripts={[]} credentials={[]} onConflict={vi.fn()} onSaved={onSaved} onAdded={vi.fn()} onClose={vi.fn()} onSessionLost={vi.fn()} />
        </>
      );
    }
    render(<Page />);
    const editor = within(screen.getByRole('dialog'));
    await waitFor(() => expect(editor.getByRole('textbox', { name: /^Name\s*\*?$/ })).toHaveFocus());
    expect(editor.getByRole('textbox', { name: 'Source' })).toHaveValue('https://old.example/block.txt');
    fireEvent.change(editor.getByRole('textbox', { name: 'Description' }), { target: { value: 'mine' } });
    fireEvent.change(editor.getByRole('combobox', { name: 'State' }), { target: { value: 'hold' } });
    fireEvent.click(editor.getByRole('switch', { name: /^Skip certificate check/ }));
    fireEvent.click(editor.getByRole('switch', { name: /^Allow TLS 1.0 and 1.1/ }));
    fireEvent.click(screen.getByRole('button', { name: 'arrive', hidden: true }));
    expect(editor.getByText('A feed of the catalog')).toBeInTheDocument();
    expect(editor.getByRole('textbox', { name: 'Source' })).toHaveValue('https://isc.sans.edu/block.txt');
    save(editor);
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(operations[0].value).toMatchObject({ description: 'mine', state: 'hold', source: 'https://isc.sans.edu/block.txt', skipCertificateCheck: true, allowOldTls: true });
    expect(operations[0].value).not.toHaveProperty('script');
  });

  it('asks how often a Custom Source is looked up only while it holds a domain name, and never offers Never', async () => {
    const operations = saves(refusal('/operations/0/value/text', 'Line 2 is an AS number.'));
    vi.stubGlobal('crypto', { randomUUID: () => 'id-new' });
    const { editor } = await renderEditor({ feed: { family: 'ipv4', kind: 'custom' }, saved: undefined });
    fireEvent.change(editor.getByRole('textbox', { name: /^Name/ }), { target: { value: 'mine' } });
    const text = editor.getByRole('textbox', { name: 'Content' });
    fireEvent.change(text, { target: { value: '192.0.2.1' } });
    expect(editor.queryByRole('combobox', { name: 'Update' })).toBeNull();
    fireEvent.change(text, { target: { value: '192.0.2.1\nexample.com' } });
    const every = editor.getByRole('combobox', { name: 'Update' });
    expect(within(every).queryByRole('option', { name: 'Never' })).toBeNull();
    fireEvent.change(every, { target: { value: '4h' } });
    save(editor);
    expect(await editor.findByText('Line 2 is an AS number.')).toBeInTheDocument();
    await waitFor(() => expect(text).toHaveFocus());
    expect(operations.map((o) => o.value)).toEqual([{ id: 'id-new', name: 'mine', family: 'ipv4', kind: 'custom', text: '192.0.2.1\nexample.com', update: { every: '4h' } }]);
  });

  it('hides the schedule of a feed on hold, and says that Updates do not download it', async () => {
    const { editor } = await renderEditor();
    const state = editor.getByRole('combobox', { name: 'State' });
    expect(editor.getByRole('combobox', { name: 'Update' })).toBeInTheDocument();
    fireEvent.change(state, { target: { value: 'hold' } });
    expect(editor.queryByRole('combobox', { name: 'Update' })).toBeNull();
    expect(state).toHaveAccessibleDescription(/Updates do not download it again/);
  });

  it('says that a local file is in no backup, and offers no sign-in for it', async () => {
    const { editor } = await renderEditor();
    expect(editor.getByRole('switch', { name: /Sign in/ })).toBeInTheDocument();
    fireEvent.change(editor.getByRole('textbox', { name: 'Source' }), { target: { value: 'file:///var/lib/andaru/pfblockerng/feeds/a.txt' } });
    expect(editor.getByText(/No backup holds the file of a local feed/)).toBeInTheDocument();
    expect(editor.queryByRole('switch', { name: /Sign in/ })).toBeNull();
  });

  it('refuses sign-in without credentials, and a shipped script without a file name, at their fields', async () => {
    const operations = saves();
    const { editor } = await renderEditor();
    fireEvent.click(editor.getByRole('switch', { name: /Sign in/ }));
    save(editor);
    const credentials = editor.getByRole('combobox', { name: 'Credentials' });
    expect(credentials).toHaveAttribute('aria-invalid', 'true');
    await waitFor(() => expect(credentials).toHaveFocus());
    fireEvent.click(editor.getByRole('switch', { name: /Sign in/ }));
    const choice = editor.getByRole('combobox', { name: /^Script/ });
    fireEvent.change(choice, { target: { value: 'shipped' } });
    save(editor);
    const file = () => editor.getByRole('textbox', { name: /File name of the script/ });
    await waitFor(() => expect(file()).toHaveFocus());
    expect(file()).toHaveAttribute('aria-invalid', 'true');
    // The refusal was of that choice: another one starts without it.
    fireEvent.change(choice, { target: { value: '' } });
    expect(choice).not.toHaveAttribute('aria-invalid', 'true');
    fireEvent.change(choice, { target: { value: 'shipped' } });
    expect(file()).not.toHaveAttribute('aria-invalid', 'true');
    expect(operations).toEqual([]);
  });

  it('marks a refused header at its own input', async () => {
    saves(refusal('/operations/0/value/headers/0/value', 'No field token.'));
    const feed = { ...drop, credential: 'fcr_1', headers: [{ name: 'X-Key', value: 'k {key}' }] };
    const { editor } = await renderEditor({ feed, saved: item(feed), credentials: [item({ id: 'fcr_1', name: 'Vendor', secrets: { key } })] });
    save(editor);
    expect(await editor.findByText('No field token.')).toBeInTheDocument();
    const value = editor.getByRole('textbox', { name: 'Value of header 1' });
    expect(value).toHaveAttribute('aria-invalid', 'true');
    await waitFor(() => expect(value).toHaveFocus());
  });

  it('marks no header row that was not sent', async () => {
    const operations = saves(refusal('/operations/0/value/headers/0/name', 'No such name.'));
    const feed = { ...drop, credential: 'fcr_1', headers: [{ name: '', value: '' }, { name: 'X Key', value: 'k {key}' }] };
    const { editor } = await renderEditor({ feed, saved: item(feed), credentials: [item({ id: 'fcr_1', name: 'Vendor', secrets: { key } })] });
    save(editor);
    expect(await editor.findAllByText('No such name.')).toHaveLength(1);
    expect(operations[0].value.headers).toEqual([{ name: 'X Key', value: 'k {key}' }]);
    expect(editor.getByRole('textbox', { name: 'Name of header 1' })).not.toHaveAttribute('aria-invalid', 'true');
    expect(editor.getByRole('textbox', { name: 'Name of header 2' })).toHaveAttribute('aria-invalid', 'true');
  });

  it('moves no refusal of a header to another one when rows go', async () => {
    saves(refusal('/operations/0/value/headers/1/value', 'No field token.'));
    const feed = { ...drop, credential: 'fcr_1', headers: ['A', 'B', 'C'].map((name) => ({ name, value: '{key}' })) };
    const { editor } = await renderEditor({ feed, saved: item(feed), credentials: [item({ id: 'fcr_1', name: 'Vendor', secrets: { key } })] });
    save(editor);
    expect(await editor.findByText('No field token.')).toBeInTheDocument();
    // A row that is empty is not sent: the others keep their places.
    fireEvent.click(editor.getByRole('button', { name: 'Add header' }));
    expect(editor.getByRole('textbox', { name: 'Value of header 2' })).toHaveAttribute('aria-invalid', 'true');
    fireEvent.click(editor.getByRole('button', { name: 'Remove header 2' }));
    expect(editor.getByRole('textbox', { name: 'Value of header 2' })).not.toHaveAttribute('aria-invalid', 'true');
    expect(editor.queryByText('No field token.')).toBeNull();
  });

  it.each([
    ['a feed of the catalog', catalog],
    ['a feed whose catalog is not read', read(undefined, 'No catalog.')],
  ])('shows a refusal without an input on the page as the form\'s own, for %s', async (_, state) => {
    saves(() => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: [
      { path: '/operations/0/value/headers/0/name', message: 'No such name.' }, { path: '/operations/0/value/passwordField', message: 'No such field.' }, { path: '/operations/0/value/name', message: 'Taken.' },
    ] } }));
    const feed = { ...isc, credential: 'fcr_1', headers: [{ name: 'X-Key', value: 'k {key}' }] };
    const { editor } = await renderEditor({ feed, saved: item(feed), catalog: state, credentials: [item({ id: 'fcr_1', name: 'Vendor', secrets: { key } })] });
    save(editor);
    expect(await editor.findByRole('alert', { name: 'The feed was not saved' })).toHaveTextContent('No such name. No such field.');
    expect(editor.getByText('Taken.')).toBeInTheDocument();
  });

  it('opens and focuses a refused field of a folded part', async () => {
    saves(refusal('/operations/0/value/downloadFrom', 'Not an address of this firewall.'));
    const { editor } = await renderEditor();
    fireEvent.click(editor.getByRole('button', { name: 'More options' }));
    fireEvent.change(editor.getByLabelText('Download from address'), { target: { value: '203.0.113.9' } });
    fireEvent.click(editor.getByRole('button', { name: 'Fewer options' }));
    save(editor);
    expect(await editor.findByText('Not an address of this firewall.')).toBeInTheDocument();
    await waitFor(() => expect(editor.getByLabelText('Download from address')).toHaveFocus());
  });

  it.each([
    ['skipCertificateCheck', /^Skip certificate check/, 'allowOldTls'],
    ['allowOldTls', /^Allow TLS 1.0 and 1.1/, 'skipCertificateCheck'],
  ])('saves %s alone', async (setting, name, other) => {
    const operations = saves();
    const { editor, onSaved } = await renderEditor();
    fireEvent.click(editor.getByRole('switch', { name }));
    save(editor);
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(operations[0].value).toMatchObject({ state: 'enabled', [setting]: true });
    expect(operations[0].value).not.toHaveProperty(other);
  });

  it('saves neither of the two settings with credentials, and says why', async () => {
    const operations = saves();
    const { editor, onSaved } = await renderEditor({ credentials: [item({ id: 'fcr_1', name: 'Vendor', secrets: { key } })] });
    const both = [/^Skip certificate check/, /^Allow TLS 1.0 and 1.1/].map((name) => editor.getByRole('switch', { name }));
    both.forEach((s) => fireEvent.click(s));
    fireEvent.click(editor.getByRole('switch', { name: /Sign in/ }));
    fireEvent.change(editor.getByRole('combobox', { name: 'Credentials' }), { target: { value: 'fcr_1' } });
    for (const s of both) {
      expect(s).toBeDisabled();
      expect(s).not.toBeChecked();
      expect(s).toHaveAccessibleName(/Not available with credentials/);
    }
    fireEvent.change(editor.getByRole('combobox', { name: 'Password field' }), { target: { value: 'key' } });
    save(editor);
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(operations[0].value).toMatchObject({ credential: 'fcr_1' });
    expect(operations[0].value).not.toHaveProperty('skipCertificateCheck');
    expect(operations[0].value).not.toHaveProperty('allowOldTls');
  });

  it('gives the two settings back once Sign in is off, and warns in color only for one that is on', async () => {
    const { editor } = await renderEditor({ credentials: [item({ id: 'fcr_1', name: 'Vendor', secrets: { key } })] });
    const skip = editor.getByRole('switch', { name: /^Skip certificate check/ }), old = editor.getByRole('switch', { name: /^Allow TLS 1.0 and 1.1/ }), warning = () => editor.getByText(/could change the list/);
    expect(warning()).not.toHaveClass('warning-text');
    fireEvent.click(skip);
    fireEvent.click(old);
    expect(warning()).toHaveClass('warning-text');
    fireEvent.click(editor.getByRole('switch', { name: /Sign in/ }));
    fireEvent.change(editor.getByRole('combobox', { name: 'Credentials' }), { target: { value: 'fcr_1' } });
    expect(skip).toBeDisabled();
    fireEvent.click(editor.getByRole('switch', { name: /Sign in/ }));
    for (const s of [skip, old]) {
      expect(s).toBeEnabled();
      expect(s).toBeChecked();
    }
  });

  it('shows a refusal of either of the two settings at its switch', async () => {
    saves(() => jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'Refused.', details: ['skipCertificateCheck', 'allowOldTls'].map((f) => ({ path: `/operations/0/value/${f}`, message: `No ${f}.` })) } }));
    const { editor } = await renderEditor();
    save(editor);
    expect(await editor.findByRole('switch', { name: /^Skip certificate check.*No skipCertificateCheck\./ })).toBeInTheDocument();
    expect(editor.getByRole('switch', { name: /^Allow TLS 1.0 and 1.1.*No allowOldTls\./ })).toBeInTheDocument();
  });

  it('reads Flex by the credentials that the feed was saved with, also when the catalog wants none now', async () => {
    const feed: PfbFeed = { ...isc, state: 'flex', credential: 'fcr_1' };
    const { editor } = await renderEditor({ feed, saved: item(feed) });
    for (const name of [/^Skip certificate check/, /^Allow TLS 1.0 and 1.1/]) expect(editor.getByRole('switch', { name })).not.toBeChecked();
  });

  it('chooses the script and the credentials that were added from it, and keeps the field names they have', async () => {
    const operations = saves(undefined, {
      'POST /api/v1/config/pfblockerng/scripts': () => jsonResponse(201, { value: { id: 'lsc_9', name: 'ip_pre_x.star', content: 'x' }, version: '1' }),
      'POST /api/v1/config/pfblockerng/credentials': () => jsonResponse(201, { value: { id: 'fcr_9', name: 'Vendor', secrets: { user: key, token: key } }, version: '1' }),
    });
    const feed = { ...drop, credential: 'fcr_1', userField: 'user', passwordField: 'key' };
    const { editor, onSaved, onAdded } = await renderEditor({ feed, saved: item(feed), credentials: [item({ id: 'fcr_1', name: 'Old', secrets: { user: key, key } }), item({ id: 'fcr_2', name: 'Other', secrets: { key } })] });
    const fields = () => ['User name field', 'Password field'].map((name) => (editor.getByRole('combobox', { name }) as HTMLSelectElement).value);
    // Chosen credentials keep the field they have; back to the first, the one the feed came with is there again.
    fireEvent.change(editor.getByRole('combobox', { name: 'Credentials' }), { target: { value: 'fcr_2' } });
    expect(fields()).toEqual(['', 'key']);
    fireEvent.change(editor.getByRole('combobox', { name: 'Credentials' }), { target: { value: 'fcr_1' } });
    expect(fields()).toEqual(['user', 'key']);

    fireEvent.click(editor.getByRole('button', { name: 'Add credentials' }));
    const modal = within(await screen.findByRole('dialog', { name: 'Add credentials' }));
    fireEvent.change(modal.getByRole('textbox', { name: /^Name\s*\*?$/ }), { target: { value: 'Vendor' } });
    // A value left empty is refused at its field, which takes the focus.
    fireEvent.click(modal.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(modal.getByLabelText('Value of field 1')).toHaveFocus());
    fireEvent.change(modal.getByLabelText('Value of field 1'), { target: { value: 'k' } });
    fireEvent.click(modal.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(editor.getByRole('combobox', { name: 'Credentials' })).toHaveValue('fcr_9'));

    fireEvent.click(editor.getByRole('button', { name: 'Add script' }));
    const script = within(await screen.findByRole('dialog', { name: 'Add script' }));
    fireEvent.change(script.getByRole('textbox', { name: /^File name/ }), { target: { value: 'ip_pre_x.star' } });
    fireEvent.change(script.getByRole('textbox', { name: /^Script/ }), { target: { value: 'x' } });
    fireEvent.click(script.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(editor.getByRole('combobox', { name: /^Script/ })).toHaveValue('lsc_9'));
    expect(onAdded).toHaveBeenCalledTimes(2);

    save(editor);
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(operations[0].value).toMatchObject({ credential: 'fcr_9', userField: 'user', script: 'lsc_9' });
    expect(operations[0].value).not.toHaveProperty('passwordField');
  });

  it('asks the page to read again when credentials added from it meet a change made elsewhere, and offers those', async () => {
    saves(undefined, { 'POST /api/v1/config/pfblockerng/credentials': () => jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'Changed.' } }) });
    const api = new ApiClient('');
    api.setCSRFToken('csrf');
    function Page() {
      const [read, setRead] = useState(false);
      return <PfbFeedEditor api={api} feed={drop} saved={item(drop)} feeds={[item(drop)]} lists={[]} catalog={catalog} scripts={[]} credentials={read ? [item({ id: 'fcr_2', name: 'Elsewhere', secrets: {} })] : []}
        onConflict={() => setRead(true)} onSaved={vi.fn()} onAdded={vi.fn()} onClose={vi.fn()} onSessionLost={vi.fn()} />;
    }
    render(<Page />);
    const editor = within(screen.getByRole('dialog'));
    fireEvent.click(editor.getByRole('switch', { name: /Sign in/ }));
    fireEvent.click(editor.getByRole('button', { name: 'Add credentials' }));
    const modal = within(await screen.findByRole('dialog', { name: 'Add credentials' }));
    fireEvent.change(modal.getByRole('textbox', { name: /^Name\s*\*?$/ }), { target: { value: 'Vendor' } });
    fireEvent.change(modal.getByLabelText('Value of field 1'), { target: { value: 'k' } });
    fireEvent.click(modal.getByRole('button', { name: 'Save' }));
    expect(await editor.findByRole('option', { name: 'Elsewhere', hidden: true })).toBeInTheDocument();
  });
});
