import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { ApiClient, ApiError, type ManagementDhcp } from '../api';
import { act, render, screen, waitFor, within } from '../test/render';
import { FactoryResetPanel } from './FactoryResetPanel';

const offered = { enabled: true, first: '192.168.1.100', last: '192.168.1.199' };
const url = 'https://192.168.1.1:8443';

// newApi is a client whose engine offers the derived range, or offer when given.
function newApi(offer: ManagementDhcp | null = offered) {
  const api = new ApiClient('csrf');
  vi.spyOn(api, 'factoryResetOffer').mockResolvedValue({ dhcp: offer, droppedKernelArguments: [], url, lan: 'lan-1' });
  return api;
}

async function openDialog() {
  await userEvent.click(screen.getByRole('button', { name: 'Factory reset…' }));
  return screen.findByRole('dialog');
}

async function fill(current: string, confirmation: string, before?: (dialog: HTMLElement) => Promise<void>) {
  const dialog = await openDialog();
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Erase and reset' })).toBeEnabled());
  if (before) await before(dialog);
  if (current) await userEvent.type(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' }), current);
  await userEvent.type(within(dialog).getByLabelText(/^New password for admin/, { selector: 'input' }), 'violet-lemur-session-key-2026');
  await userEvent.type(within(dialog).getByLabelText(/^Confirm the new password for admin/, { selector: 'input' }), confirmation);
  await userEvent.click(within(dialog).getByRole('button', { name: 'Erase and reset' }));
  return dialog;
}

const elsewhere = 'https://10.9.8.1:8443';

it('says what is lost and sends both passwords, then ends the session where the reset says the box comes back', async () => {
  const api = newApi();
  const factoryReset = vi.spyOn(api, 'factoryReset').mockResolvedValue({ state: 'resetting', url: elsewhere });
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  await fill('my-password', 'violet-lemur-session-key-2026');
  expect(factoryReset).toHaveBeenCalledWith('my-password', 'violet-lemur-session-key-2026', offered, 'lan-1');
  expect(onStarted).toHaveBeenCalledExactlyOnceWith({ url: elsewhere, certain: true });
});

it.each([
  { what: 'names no address when the reset gives none', answer: { state: 'resetting' as const }, want: '' },
  { what: 'names the offer\'s address when the answer did not arrive whole', answer: undefined, want: url },
])('$what', async ({ answer, want }) => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockResolvedValue(answer);
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  await fill('my-password', 'violet-lemur-session-key-2026');
  expect(onStarted).toHaveBeenCalledExactlyOnceWith({ url: want, certain: true });
});

it('says before the passwords what is kept and where the box comes back, and starts at the current password', async () => {
  render(<FactoryResetPanel api={newApi()} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  await waitFor(() => expect(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' })).toHaveFocus());
  const form = dialog.querySelector('form');
  expect(form).toHaveAccessibleDescription(/Only the management interface's static IPv4 settings and allowed sources are kept\. Everything else is deleted/);
  expect(form).toHaveAccessibleDescription(/The web interface comes back at https:\/\/192\.168\.1\.1:8443\. Access from a WAN/);
});

it('refuses a mismatched new password on its field, focused, without sending it', async () => {
  const api = newApi();
  const factoryReset = vi.spyOn(api, 'factoryReset');
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2025');
  const confirm = within(dialog).getByLabelText(/^Confirm the new password for admin/, { selector: 'input' });
  expect(confirm).toHaveFocus();
  expect(confirm).toHaveAccessibleDescription(/do not match/);
  expect(factoryReset).not.toHaveBeenCalled();
});

it('asks for the current password before sending', async () => {
  const api = newApi();
  const factoryReset = vi.spyOn(api, 'factoryReset');
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('', 'violet-lemur-session-key-2026');
  expect(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' })).toHaveFocus();
  expect(factoryReset).not.toHaveBeenCalled();
});

it('shows the engine refusal, keeps the form, and keeps the session', async () => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(409, 'FACTORY_RESET_BUSY', 'A connectivity apply is in progress.', []));
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('A connectivity apply is in progress.');
  await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveFocus());
  expect(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' })).toHaveValue('my-password');
  expect(onStarted).not.toHaveBeenCalled();
});

it('shows the new address and range when the LAN changed since the offer, and keeps the passwords', async () => {
  const api = newApi();
  const changed = { enabled: true, first: '10.9.8.100', last: '10.9.8.199' };
  const factoryReset = vi.spyOn(api, 'factoryReset')
    .mockRejectedValueOnce(new ApiError(409, 'FACTORY_RESET_OUTDATED', 'The management network has changed.', []))
    .mockResolvedValueOnce(undefined);
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  // The new offer fails at first, and arrives while the loader stands in the form's place.
  let arrive = () => {};
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026', async () => {
    vi.spyOn(api, 'factoryResetOffer')
      .mockRejectedValueOnce(new ApiError(503, 'UNAVAILABLE', 'Not now.', []))
      .mockReturnValue(new Promise((resolve) => { arrive = () => resolve({ dhcp: changed, droppedKernelArguments: [], url: elsewhere, lan: 'lan-2' }); }));
  });
  await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveTextContent('Not now.'));
  await userEvent.click(within(dialog).getByRole('button', { name: 'Try again' }));
  await within(dialog).findByLabelText('Loading the factory reset options');
  arrive();
  await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveFocus());
  expect(within(dialog).getByRole('alert')).toHaveTextContent('The management network has changed.');
  expect(within(dialog).getByText(/https:\/\/10\.9\.8\.1:8443/)).toBeInTheDocument();
  expect(within(dialog).getByLabelText(/^DHCP range start/)).toHaveValue('10.9.8.100');
  expect(onStarted).not.toHaveBeenCalled();

  await userEvent.click(within(dialog).getByRole('button', { name: 'Erase and reset' }));
  expect(factoryReset).toHaveBeenLastCalledWith('my-password', 'violet-lemur-session-key-2026', changed, 'lan-2');
  expect(onStarted).toHaveBeenCalledExactlyOnceWith({ url: elsewhere, certain: true });
});

it('asks for a wrong current password again, focused', async () => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(403, 'PASSWORD_INCORRECT', 'Your password is not correct.', []));
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('Your password is not correct.');
  const current = within(dialog).getByLabelText(/^Your current password/, { selector: 'input' });
  expect(current).toHaveValue('');
  await waitFor(() => expect(current).toHaveFocus());
});

it.each([[0, 'DISCONNECTED'], [502, 'BACKEND_UNAVAILABLE'], [504, 'HTTP_504']])('takes a connection lost with %i for a reset that may have happened', async (status, code) => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(status, code, 'The engine is unreachable.', []));
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  await fill('my-password', 'violet-lemur-session-key-2026');
  expect(onStarted).toHaveBeenCalledExactlyOnceWith({ url, certain: false });
});

it.each([[500, 'FACTORY_RESET_FAILED'], [503, 'AUDIT_UNAVAILABLE']])("keeps the dialog on the engine's own %i", async (status, code) => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(status, code, 'It did not work.', []));
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('It did not work.');
  expect(onStarted).not.toHaveBeenCalled();
});

it('offers the DHCP range the engine derives, and sends the one chosen', async () => {
  const api = newApi();
  const factoryReset = vi.spyOn(api, 'factoryReset').mockResolvedValue({ state: 'resetting' });
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  await fill('my-password', 'violet-lemur-session-key-2026', async (dialog) => {
    expect(within(dialog).getByRole('switch', { name: /DHCP server on the management LAN/ })).toBeChecked();
    const last = within(dialog).getByLabelText(/^DHCP range end/, { selector: 'input' });
    expect(within(dialog).getByLabelText(/^DHCP range start/, { selector: 'input' })).toHaveValue('192.168.1.100');
    await userEvent.clear(last);
    await userEvent.type(last, ' 192.168.1.150 ');
  });
  expect(factoryReset).toHaveBeenCalledWith('my-password', 'violet-lemur-session-key-2026', { ...offered, last: '192.168.1.150' }, 'lan-1');
});

it('sends the DHCP server off when it is turned off', async () => {
  const api = newApi();
  const factoryReset = vi.spyOn(api, 'factoryReset').mockResolvedValue({ state: 'resetting' });
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  await fill('my-password', 'violet-lemur-session-key-2026', async (dialog) => {
    await userEvent.click(within(dialog).getByRole('switch', { name: /DHCP server on the management LAN/ }));
    expect(within(dialog).queryByLabelText(/^DHCP range start/, { selector: 'input' })).not.toBeInTheDocument();
  });
  expect(factoryReset).toHaveBeenCalledWith('my-password', 'violet-lemur-session-key-2026', { enabled: false }, 'lan-1');
});

it('says a range the kept LAN does not take beside it, focused', async () => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(422, 'VALIDATION_FAILED', 'The request is not valid.', [
    { path: '/dhcp/0/ranges/0', message: "The range must lie inside the segment's subnet." },
  ]));
  const onStarted = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={onStarted} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  const first = within(dialog).getByLabelText(/^DHCP range start/, { selector: 'input' });
  await waitFor(() => expect(first).toHaveFocus());
  for (const field of [first, within(dialog).getByLabelText(/^DHCP range end/, { selector: 'input' })]) {
    expect(field).toHaveAttribute('aria-invalid', 'true');
    expect(field).toHaveAccessibleErrorMessage("The range must lie inside the segment's subnet.");
  }
  expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
  expect(onStarted).not.toHaveBeenCalled();
});

it('names the console at once when no management LAN is kept, and asks nothing', async () => {
  render(<FactoryResetPanel api={newApi(null)} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('andaru ctl factory-reset run');
  expect(dialog.querySelector('input')).toBeNull();
  expect(within(dialog).queryByRole('button', { name: 'Erase and reset' })).not.toBeInTheDocument();
  const close = within(dialog).getByText('Close').closest('button')!;
  await waitFor(() => expect(close).toHaveFocus());
  await userEvent.click(close);
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
});

it('moves the focus to the console text\'s button wherever it was while the offer loaded', async () => {
  const api = newApi();
  let answer!: (offer: Awaited<ReturnType<ApiClient['factoryResetOffer']>>) => void;
  vi.spyOn(api, 'factoryResetOffer').mockReturnValue(new Promise((resolve) => { answer = resolve; }));
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  act(() => within(dialog).getByRole('button', { name: 'Close' }).focus());
  await act(async () => answer({ dhcp: null }));
  expect(within(dialog).getByText('Close').closest('button')).toHaveFocus();
});

it('starts at the current password without scrolling the warning away', async () => {
  const focus = vi.spyOn(HTMLElement.prototype, 'focus');
  render(<FactoryResetPanel api={newApi()} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  const current = await within(dialog).findByLabelText(/^Your current password/, { selector: 'input' });
  await waitFor(() => expect(current).toHaveFocus());
  const options = focus.mock.calls.filter((_, i) => focus.mock.contexts[i] === current).map(([option]) => option);
  focus.mockRestore();
  expect(options).not.toHaveLength(0);
  for (const option of options) expect(option).toEqual({ preventScroll: true });
});

it('keeps the kernel arguments that go folded until asked for', async () => {
  const api = newApi();
  vi.spyOn(api, 'factoryResetOffer').mockResolvedValue({ dhcp: offered, droppedKernelArguments: ['quiet', 'nosmt=force'], url });
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  const toggle = await within(dialog).findByRole('button', { name: 'Kernel arguments that are removed' });
  expect(toggle).toHaveAttribute('aria-expanded', 'false');
  // React renders what a folded Collapse keeps mounted (a hidden Activity) after the rest, so it is waited for.
  expect(await within(dialog).findByText(/nosmt=force/)).not.toBeVisible();
  await userEvent.click(toggle);
  expect(toggle).toHaveAttribute('aria-expanded', 'true');
  expect(within(dialog).getByText(/nosmt=force/)).toHaveTextContent('quiet nosmt=force');
  await waitFor(() => expect(within(dialog).getByText(/nosmt=force/)).toBeVisible());
});

it.each([['none', []], ['unknown', null], ['missing', undefined], ['not a list', 'quiet' as unknown as string[]]])('says nothing about kernel arguments when they are %s', async (_, droppedKernelArguments) => {
  const api = newApi();
  vi.spyOn(api, 'factoryResetOffer').mockResolvedValue({ dhcp: offered, droppedKernelArguments, url });
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Erase and reset' })).toBeEnabled());
  expect(within(dialog).queryByText(/Kernel arguments/)).not.toBeInTheDocument();
});

it('says that the box restarts by itself while the reset runs, and cannot be closed', async () => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockReturnValue(new Promise(() => {}));
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  await waitFor(() => expect(within(dialog).getByText(/This can take some minutes\. The box then restarts by itself\./)).toHaveFocus());
  expect(within(dialog).getByRole('button', { name: 'Close' })).toBeDisabled();
  expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
  await userEvent.keyboard('{Escape}');
  expect(screen.getByRole('dialog')).toBeInTheDocument();
});

it('asks nothing until it knows whether a management LAN is kept', async () => {
  const api = new ApiClient('csrf');
  let answer: (offer: { dhcp: ManagementDhcp | null }) => void = () => {};
  vi.spyOn(api, 'factoryResetOffer').mockReturnValue(new Promise((resolve) => { answer = resolve; }));
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  expect(within(dialog).getByLabelText('Loading the factory reset options')).toBeInTheDocument();
  expect(dialog.querySelector('input')).toBeNull();
  answer({ dhcp: offered });
  await waitFor(() => expect(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' })).toHaveFocus());
  // No address in the offer: only the rest is said.
  expect(within(dialog).queryByText(/comes back at/)).not.toBeInTheDocument();
  expect(within(dialog).getByText(/Access from a WAN/)).toBeInTheDocument();
});

it('cannot erase before the offer arrives, says why it did not, and asks again', async () => {
  const api = new ApiClient('csrf');
  const offer = vi.spyOn(api, 'factoryResetOffer')
    .mockRejectedValueOnce(new ApiError(503, 'STORE_UNAVAILABLE', 'The engine is busy.', []))
    .mockResolvedValueOnce({ dhcp: offered });
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await openDialog();
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('The engine is busy.');
  expect(within(dialog).getByRole('button', { name: 'Erase and reset' })).toBeDisabled();
  await userEvent.click(within(dialog).getByRole('button', { name: 'Try again' }));
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Erase and reset' })).toBeEnabled());
  expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
  expect(offer).toHaveBeenCalledTimes(2);
});

it('drops the answer to an offer asked for before the dialog was closed', async () => {
  const api = new ApiClient('csrf');
  let fail: (error: unknown) => void = () => {};
  vi.spyOn(api, 'factoryResetOffer')
    .mockReturnValueOnce(new Promise((_, reject) => { fail = reject; }))
    .mockResolvedValueOnce({ dhcp: offered });
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  await userEvent.click(within(await openDialog()).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  const dialog = await openDialog();
  await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Erase and reset' })).toBeEnabled());
  // act returns once React has rendered what the refusal led to, so an answer that was not dropped shows by then.
  await act(async () => { fail(new ApiError(503, 'STORE_UNAVAILABLE', 'The engine is busy.', [])); });
  expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
});

it('asks for both ends of a range before sending', async () => {
  const api = newApi({ enabled: false });
  const factoryReset = vi.spyOn(api, 'factoryReset');
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026', async (dialog) => {
    const on = within(dialog).getByRole('switch', { name: /DHCP server on the management LAN/ });
    expect(on).not.toBeChecked();
    await userEvent.click(on);
    await userEvent.type(within(dialog).getByLabelText(/^DHCP range start/, { selector: 'input' }), '10.0.0.2');
  });
  expect(within(dialog).getByLabelText(/^DHCP range start/, { selector: 'input' })).toHaveFocus();
  expect(within(dialog).getByText(/Enter where the range starts and ends/)).toBeInTheDocument();
  expect(factoryReset).not.toHaveBeenCalled();
});

it.each([
  ['the current password', new ApiError(403, 'PASSWORD_INCORRECT', 'Your password is not correct.', []), /^Your current password/],
  ['the new password', new ApiError(400, 'PASSWORD_POLICY', 'The password is too common.', []), /^New password for admin/],
  ['the DHCP range', new ApiError(422, 'VALIDATION_FAILED', 'The request is not valid.', [{ path: '/dhcp/0/ranges/0', message: 'The range is too long.' }]), /^DHCP range start/],
])('moves the focus to %s the engine refused, once, when its field is enabled again', async (_, refusal, label) => {
  const api = newApi();
  let refuse: (error: Error) => void = () => undefined;
  vi.spyOn(api, 'factoryReset').mockImplementation(() => new Promise<never>((_resolve, reject) => { refuse = reject; }));
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={vi.fn()} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  const field = within(dialog).getByLabelText(label, { selector: 'input' });
  await waitFor(() => expect(field).toBeDisabled());
  // A frame may come before React enables the field again: focus must not depend on one.
  vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => { queueMicrotask(() => callback(0)); return 0; });
  refuse(refusal);
  await waitFor(() => expect(field).toHaveFocus());

  // Refused for another reason next, the field does not take the focus again.
  await userEvent.type(within(dialog).getByLabelText(/^Your current password/, { selector: 'input' }), 'x');
  await userEvent.click(within(dialog).getByRole('button', { name: 'Erase and reset' }));
  await waitFor(() => expect(field).toBeDisabled());
  refuse(new ApiError(409, 'FACTORY_RESET_BUSY', 'A connectivity apply is in progress.', []));
  await waitFor(() => expect(field).toBeEnabled());
  expect(field).not.toHaveFocus();
});

it('says to wait after too many wrong passwords, and does not mark the password as wrong', async () => {
  const api = newApi();
  vi.spyOn(api, 'factoryReset').mockRejectedValue(new ApiError(429, 'AUTHENTICATION_FAILED', 'Too many wrong passwords.', []));
  const onSessionLost = vi.fn();
  render(<FactoryResetPanel api={api} onStarted={vi.fn()} onSessionLost={onSessionLost} />);
  const dialog = await fill('my-password', 'violet-lemur-session-key-2026');
  expect(await within(dialog).findByRole('alert')).toHaveTextContent('Too many wrong passwords.');
  const current = within(dialog).getByLabelText(/^Your current password/, { selector: 'input' });
  expect(current).toHaveValue('my-password');
  expect(current).not.toHaveAttribute('aria-invalid', 'true');
  expect(onSessionLost).not.toHaveBeenCalled();
});
