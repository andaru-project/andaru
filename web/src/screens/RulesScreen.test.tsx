import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { expect, it, vi } from 'vitest';
import { ApiClient } from '../api';
import { badgeColor } from '../test/badge';
import { fetchRoutes, jsonResponse } from '../test/fetch';
import { session } from '../test/fixtures';
import { cleanup, render, screen, waitFor, within } from '../test/render';
import { zoneColor } from '../zones';
import { RulesScreen } from './RulesScreen';

const lan = 'zon_lan';
const wan = 'zon_wan';
const side = (zones: string[] = [], addresses: string[] = [], not?: boolean) => ({ zones, addresses, ...(not ? { not } : {}) });
const rule = (id: string, name: string, more: Record<string, unknown> = {}) => ({ id, name, enabled: true, action: 'accept', from: side([lan]), to: side(), ports: [], log: false, ...more });
const saved = [
  rule('rul_a', 'LAN out, except the printers', { from: side([lan], ['adr_printers'], true), to: side([wan]), ports: ['svc_https'] }),
  rule('rul_b', 'DNS to the firewall', { to: side(['zon_firewall']), ports: ['svc_dns'], log: true }),
  rule('rul_c', 'Old rule', { enabled: false, action: 'drop', from: side(), description: 'Kept for reference' }),
];
const config = (value: Record<string, unknown> = {}) => ({ state: 'saved', savedVersion: '9', unusedSecrets: [], value: {
  links: [], zones: [{ id: lan, name: 'lan' }, { id: wan, name: 'wan' }],
  segments: [{ id: 'seg_lan', name: 'LAN', link: 'lnk_a', zone: lan, addressing: { ipv4: { mode: 'static' }, ipv6: { mode: 'none' } } }],
  management: { segment: 'seg_lan' },
  aliases: { addresses: [{ id: 'adr_printers', name: 'printers', kind: 'group' }], ports: [{ id: 'svc_https', name: 'HTTPS', protocol: 'tcp' }, { id: 'svc_dns', name: 'DNS', protocol: 'udp' }] },
  nat: { portForwards: [{ id: 'pfw_a', enabled: true, filterRule: 'auto' }, { id: 'pfw_b', enabled: true, filterRule: 'none' }, { id: 'pfw_c', enabled: false, filterRule: 'auto' }, { id: 'pfw_d', enabled: true, noRedirect: true }] },
  ...value,
} });
const list = (items = saved) => ({ state: 'saved', savedVersion: '9', version: '7', items: items.map((value) => ({ value, version: '5' })) });

function show(routes: Parameters<typeof fetchRoutes>[0] = {}, capabilities = ['configuration.read', 'configuration.write']) {
  const onSaved = vi.fn();
  const fetch = fetchRoutes({ '/api/v1/config/rules': list(), '/api/v1/config': config(), ...routes });
  const { unmount } = render(<MemoryRouter><RulesScreen api={new ApiClient('csrf')} session={session(capabilities)} onSaved={onSaved} onSessionLost={vi.fn()} /></MemoryRouter>);
  return { fetch, onSaved, unmount };
}
const rows = () => screen.getAllByRole('row').slice(1);
const sent = (fetch: ReturnType<typeof fetchRoutes>, method: string) => fetch.mock.calls.filter(([, init]) => init?.method === method);

it('lists the rules in execution order, each as a sentence of names', async () => {
  show();
  await screen.findByText('LAN out, except the printers');
  expect(rows().map((row) => within(row).getAllByRole('cell')[0].textContent)).toEqual(['1', '2', '3']);
  // The simulator's result links to a rule by its ID.
  expect(rows().map((row) => row.id)).toEqual(saved.map((rule) => rule.id));
  const first = within(rows()[0]).getAllByRole('cell');
  expect(first[2]).toHaveTextContent('accept');
  // "From lan, not the printers, to wan, HTTPS": the word "not", never a colour alone.
  expect(first[3]).toHaveTextContent(/zone lan.*not.*printers/);
  expect(first[4]).toHaveTextContent('wan');
  expect(first[5]).toHaveTextContent('HTTPS');
  const second = within(rows()[1]).getAllByRole('cell');
  expect(second[4]).toHaveTextContent('This firewall');
  expect(second[2]).toHaveTextContent('logs');
  const third = within(rows()[2]).getAllByRole('cell');
  expect(third[3]).toHaveTextContent('any');
  expect(third[6]).toHaveTextContent('Kept for reference');
  expect(screen.getByText('Everything else is dropped.')).toBeInTheDocument();
});

it('says what Andaru always does before any rule, and counts the port forwards that let their traffic in', async () => {
  show();
  const fixed = await screen.findByRole('region', { name: 'Before any rule' });
  expect(fixed).toHaveTextContent('The web interface (TCP 8443) on this firewall is always accepted from the management segment, LAN. SSH is off.');
  expect(fixed).toHaveTextContent('Port forwards that let their own traffic in: 1.');
});

it('names SSH\'s port in the anti-lockout rule while SSH is on', async () => {
  show({ '/api/v1/config': config({ management: { segment: 'seg_lan', ssh: { enabled: true, port: 2222, passwords: false } } }) });
  const fixed = await screen.findByRole('region', { name: 'Before any rule' });
  expect(fixed).toHaveTextContent('SSH (TCP 2222) and the web interface (TCP 8443) on this firewall are always accepted from the management segment, LAN.');
});

it('names the allowed sources the anti-lockout rule takes, an alias by its name and a literal as written', async () => {
  show({ '/api/v1/config': config({ management: { segment: 'seg_lan', allowedSources: ['adr_printers', '192.0.2.10'] } }) });
  const fixed = await screen.findByRole('region', { name: 'Before any rule' });
  expect(fixed).toHaveTextContent('accepted from printers and 192.0.2.10 on the management segment, LAN, and dropped from every other host on any segment');
  // SSH is off: the rule names the web interface alone.
  expect(fixed).not.toHaveTextContent('SSH (TCP');
});

it('says the filter is off without a management segment, rather than showing rules that look live', async () => {
  show({ '/api/v1/config': config({ management: undefined }) });
  expect(await screen.findByText('No management segment is set')).toBeInTheDocument();
  // No filter is loaded, so the page does not describe one.
  await screen.findByText('Old rule');
  expect(screen.queryByRole('region', { name: 'Before any rule' })).not.toBeInTheDocument();
  expect(screen.queryByText('Everything else is dropped.')).not.toBeInTheDocument();
});

it('says why nothing passes when there are no rules', async () => {
  show({ '/api/v1/config/rules': list([]) });
  expect(await screen.findByText('No rules')).toBeInTheDocument();
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
});

it('filters without renumbering, and keeps the order locked while rows are hidden', async () => {
  const user = userEvent.setup();
  show();
  await screen.findByText('Old rule');
  await user.click(screen.getByRole('button', { name: 'Edit order' }));
  expect(screen.getByRole('button', { name: 'Move rule 3, Old rule' })).toBeInTheDocument();
  await user.type(screen.getByLabelText('Filter rules'), 'firewall');
  expect(rows()).toHaveLength(1);
  expect(within(rows()[0]).getAllByRole('cell')[0]).toHaveTextContent('2');
  // Typing in the filter locks the order again, and the page says why it cannot be unlocked now.
  expect(screen.queryByRole('button', { name: /^Move / })).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Edit order' })).toBeDisabled();
  expect(screen.getByText(/The order is locked while the filter is in use/)).toBeInTheDocument();
  // Every word must be in the row, and the words the row shows count: "logs", "not".
  const filter = screen.getByLabelText('Filter rules');
  for (const [text, positions] of [['lan wan', ['1']], ['logs', ['2']], ['not printers', ['1']], ['wan dns', []], ['  ', ['1', '2', '3']]] as const) {
    await user.clear(filter);
    await user.type(filter, text);
    expect(screen.queryAllByRole('row').slice(1).map((row) => within(row).getAllByRole('cell')[0].textContent)).toEqual(positions);
  }
  // A filter of spaces hides nothing, so it locks nothing.
  expect(screen.getByRole('button', { name: 'Edit order' })).toBeEnabled();
});

it('gives an account that may not write no controls', async () => {
  show({}, ['configuration.read']);
  await screen.findByText('Old rule');
  expect(screen.queryByRole('button', { name: 'Add rule' })).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Edit order' })).not.toBeInTheDocument();
  expect(screen.queryByRole('switch')).not.toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /^(Edit|Delete) / })).not.toBeInTheDocument();
  expect(within(rows()[2]).getAllByRole('cell')[1]).toHaveTextContent('off');
});

it('saves the enabled switch at once, as one version-checked edit', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ 'PUT /api/v1/config/rules/rul_c': { value: { ...saved[2], enabled: true }, version: '10' } });
  await user.click(await screen.findByRole('switch', { name: 'Enable rule 3, Old rule' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  const [[path, init]] = sent(fetch, 'PUT');
  expect(path).toBe('/api/v1/config/rules/rul_c');
  expect(new Headers(init?.headers).get('If-Match')).toBe('"rul_c.5"');
  expect(JSON.parse(String(init?.body))).toMatchObject({ name: 'Old rule', enabled: true, action: 'drop' });
});

it('moves a rule by its grip with the keyboard, and sends the whole order with the list version', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ 'PUT /api/v1/config/rules/order': { order: [], version: '10' } });
  await screen.findByText('Old rule');
  expect(screen.queryByRole('button', { name: /^Move / })).not.toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Edit order' }));
  screen.getByRole('button', { name: 'Move rule 3, Old rule' }).focus();
  // jsdom lays nothing out, so every row sits at the origin: the test gives each a place.
  rows().forEach((row, index) => { row.getBoundingClientRect = () => new DOMRect(0, index * 40, 600, 40); });
  await user.keyboard('[Space]');
  await user.keyboard('[ArrowUp]');
  await user.keyboard('[Space]');
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  const [[path, init]] = sent(fetch, 'PUT');
  expect(path).toBe('/api/v1/config/rules/order');
  expect(new Headers(init?.headers).get('If-Match')).toBe('"order.7"');
  expect(JSON.parse(String(init?.body))).toEqual(['rul_a', 'rul_c', 'rul_b']);
});

it('reloads and says so when a rule changed underneath, and never guesses', async () => {
  const user = userEvent.setup();
  const { fetch } = show({ 'PUT /api/v1/config/rules/rul_c': jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The object changed.' } }) });
  await user.click(await screen.findByRole('switch', { name: 'Enable rule 3, Old rule' }));
  expect(await screen.findByText(/changed by someone else/)).toBeInTheDocument();
  expect(fetch.mock.calls.filter(([path, init]) => path === '/api/v1/config/rules' && !init?.method).length).toBeGreaterThan(1);
});

it('asks once before deleting a rule, naming it', async () => {
  const user = userEvent.setup();
  const { fetch, onSaved } = show({ 'DELETE /api/v1/config/rules/rul_b': new Response(null, { status: 204 }) });
  await user.click(await screen.findByRole('button', { name: 'Delete rule 2, DNS to the firewall' }));
  const dialog = await screen.findByRole('dialog', { name: 'Delete rule' });
  expect(dialog).toHaveTextContent('Delete rule 2, DNS to the firewall?');
  expect(sent(fetch, 'DELETE')).toHaveLength(0);
  await user.click(within(dialog).getByRole('button', { name: 'Delete rule' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(new Headers(sent(fetch, 'DELETE')[0][1]?.headers).get('If-Match')).toBe('"rul_b.5"');
});

it('creates a rule from the panel, and shows the engine\'s refusals beside their fields', async () => {
  const user = userEvent.setup();
  let refuse = true;
  const { fetch, onSaved } = show({ 'POST /api/v1/config/rules': () => {
    if (!refuse) return jsonResponse(201, { value: rule('rul_new', 'Guests out'), version: '10' });
    refuse = false;
    return jsonResponse(422, { error: { code: 'VALIDATION_FAILED', message: 'The configuration is not valid.', details: [{ path: '/to/zones', message: 'The firewall stands alone as a destination.' }] } });
  } });
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  expect(within(panel).getByText('A rule needs a name.')).toBeInTheDocument();
  expect(sent(fetch, 'POST')).toHaveLength(0);
  await user.type(within(panel).getByLabelText(/^Name/), 'Guests out');
  await user.click(within(panel).getByRole('radio', { name: 'Reject' }));
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  expect(await within(panel).findByText('The firewall stands alone as a destination.')).toBeInTheDocument();
  expect(within(within(panel).getByRole('group', { name: 'To' })).getByText('The firewall stands alone as a destination.')).toBeInTheDocument();
  expect(within(within(panel).getByRole('group', { name: 'From' })).queryByText('The firewall stands alone as a destination.')).not.toBeInTheDocument();
  expect(within(panel).getByRole('alert')).toHaveTextContent('Some of the fields below were refused.');
  // What was typed is kept after a refusal.
  expect(within(panel).getByLabelText(/^Name/)).toHaveValue('Guests out');
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  expect(JSON.parse(String(sent(fetch, 'POST')[1][1]?.body))).toEqual({ name: 'Guests out', enabled: true, action: 'reject', from: side(), to: side(), ports: [], log: false });
  expect(new Headers(sent(fetch, 'POST')[1][1]?.headers).get('X-Andaru-CSRF')).toBe('csrf');
  // The panel closes and the list is read again.
  await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Add rule' })).not.toBeInTheDocument());
  expect(fetch.mock.calls.filter(([path, init]) => path === '/api/v1/config/rules' && !init?.method).length).toBeGreaterThan(1);
});

it('opens a saved rule in the panel with every field as saved, and saves it whole against its version', async () => {
  const user = userEvent.setup();
  const full = rule('rul_a', 'LAN out', { description: 'Why it is here', enabled: false, action: 'drop', from: side([lan], ['adr_printers'], true), to: side([wan]), ports: ['svc_https'], log: false, schedule: 'sch_night', cutConnections: false });
  const { fetch } = show({ '/api/v1/config/rules': list([full]), 'PUT /api/v1/config/rules/rul_a': { value: full, version: '10' } });
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, LAN out' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit rule: LAN out' });
  await user.click(within(panel).getByRole('switch', { name: 'Log what this rule matches' }));
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(sent(fetch, 'PUT')).toHaveLength(1));
  const [[, init]] = sent(fetch, 'PUT');
  expect(new Headers(init?.headers).get('If-Match')).toBe('"rul_a.5"');
  // Nothing the form did not touch is lost or changed.
  expect(JSON.parse(String(init?.body))).toEqual({ ...full, id: undefined, log: true });
});

it('drops "not" from a side that names no address to leave out', async () => {
  const user = userEvent.setup();
  const { fetch } = show({
    '/api/v1/config/rules': list([rule('rul_a', 'LAN out', { from: { zones: [lan], addresses: [], not: true } })]),
    'PUT /api/v1/config/rules/rul_a': { value: rule('rul_a', 'LAN out'), version: '10' },
  });
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, LAN out' }));
  await user.click(within(await screen.findByRole('dialog', { name: 'Edit rule: LAN out' })).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(sent(fetch, 'PUT')).toHaveLength(1));
  expect(JSON.parse(String(sent(fetch, 'PUT')[0][1]?.body)).from).toEqual({ zones: [lan], addresses: [] });
});

it('lets the firewall stand alone as a destination: choosing it leaves the other zones, and choosing another leaves it', async () => {
  const user = userEvent.setup();
  const { fetch } = show({ 'POST /api/v1/config/rules': jsonResponse(201, { value: rule('rul_new', 'To the box'), version: '10' }) });
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  await user.type(within(panel).getByLabelText(/^Name/), 'To the box');
  const zones = within(panel).getByLabelText('To: zones', { selector: 'input' });
  // The picker's list belongs to its field; jsdom does not lay it out, so it is asked for whether shown or not.
  const options = (field: HTMLElement) => within(document.getElementById(field.getAttribute('aria-controls')!)!).getAllByRole('option', { hidden: true });
  const pick = async (name: string) => { await user.click(zones); await user.click(options(zones).find((option) => option.textContent === name)!); };
  // It is offered to a rule's destination, and never to its source.
  const from = within(panel).getByLabelText('From: zones', { selector: 'input' });
  await user.click(from);
  expect(options(from).map((option) => option.textContent)).toEqual(['lan', 'wan']);
  await user.click(zones);
  expect(options(zones).map((option) => option.textContent)).toEqual(['This firewall', 'lan', 'wan']);
  await pick('wan');
  // A chosen zone shows in its own colour, as it does in the list.
  const pill = (name: string) => within(panel).getAllByText(name).map((label) => label.closest<HTMLElement>('.mantine-Pill-root')).find(Boolean)!;
  expect(pill('wan').style.background).toBe(`var(--mantine-color-${zoneColor('wan')}-light)`);
  await pick('This firewall');
  expect(pill('This firewall').style.background).toBe('');
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(sent(fetch, 'POST')).toHaveLength(1));
  expect(JSON.parse(String(sent(fetch, 'POST')[0][1]?.body)).to).toEqual({ zones: ['zon_firewall'], addresses: [] });
});

it('signs the session out when the panel\'s save finds it gone', async () => {
  const user = userEvent.setup();
  const onSessionLost = vi.fn();
  fetchRoutes({ '/api/v1/config/rules': list(), '/api/v1/config': config(), 'POST /api/v1/config/rules': jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Sign in.' } }) });
  render(<MemoryRouter><RulesScreen api={new ApiClient('csrf')} session={session(['configuration.read', 'configuration.write'])} onSaved={vi.fn()} onSessionLost={onSessionLost} /></MemoryRouter>);
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  await user.type(within(panel).getByLabelText(/^Name/), 'A rule');
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(onSessionLost).toHaveBeenCalled());
});

it('puts a rule back and says so when someone else reordered first', async () => {
  const user = userEvent.setup();
  show({ 'PUT /api/v1/config/rules/order': jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The list changed.' } }) });
  await screen.findByText('Old rule');
  await user.click(screen.getByRole('button', { name: 'Edit order' }));
  screen.getByRole('button', { name: 'Move rule 3, Old rule' }).focus();
  rows().forEach((row, index) => { row.getBoundingClientRect = () => new DOMRect(0, index * 40, 600, 40); });
  await user.keyboard('[Space]');
  await user.keyboard('[ArrowUp]');
  await user.keyboard('[Space]');
  expect(await screen.findByText(/changed by someone else/)).toBeInTheDocument();
  await waitFor(() => expect(rows().map((row) => within(row).getAllByRole('cell')[6].textContent)).toEqual(['LAN out, except the printers', 'DNS to the firewall', 'Old ruleKept for reference']));
});

it('reads the list again when the panel\'s save is refused, so the rule opens next on what is saved', async () => {
  const user = userEvent.setup();
  let version = '5';
  const { fetch } = show({
    '/api/v1/config/rules': () => jsonResponse(200, { state: 'saved', savedVersion: '9', version: '7', items: [{ value: saved[1], version }] }),
    'PUT /api/v1/config/rules/rul_b': () => {
      if (version !== '5') return jsonResponse(200, { value: saved[1], version: '7' });
      version = '6';
      return jsonResponse(412, { error: { code: 'PRECONDITION_FAILED', message: 'The object changed.' } });
    },
  });
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, DNS to the firewall' }));
  let panel = await screen.findByRole('dialog', { name: 'Edit rule: DNS to the firewall' });
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  expect(await within(panel).findByText(/changed by someone else/)).toBeInTheDocument();
  await user.click(within(panel).getByRole('button', { name: 'Cancel' }));
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, DNS to the firewall' }));
  panel = await screen.findByRole('dialog', { name: 'Edit rule: DNS to the firewall' });
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(sent(fetch, 'PUT')).toHaveLength(2));
  expect(new Headers(sent(fetch, 'PUT')[1][1]?.headers).get('If-Match')).toBe('"rul_b.6"');
});

it('reads the rules and the configuration again when a save landed between the two reads', async () => {
  let reads = 0;
  show({ '/api/v1/config': () => jsonResponse(200, reads++ === 0 ? { ...config({ aliases: { addresses: [], ports: [] } }), savedVersion: '8' } : config()) });
  await screen.findByText('LAN out, except the printers');
  // The first configuration was older than the rules and did not hold the alias the first rule names.
  expect(within(rows()[0]).getAllByRole('cell')[3]).toHaveTextContent('printers');
  expect(screen.queryByText('unknown alias')).not.toBeInTheDocument();
});

it('keeps the grips while a move is being saved, so the keyboard stays on the one that moved', async () => {
  const user = userEvent.setup();
  let answer: (response: Response) => void = () => {};
  const { fetch, onSaved } = show({ 'PUT /api/v1/config/rules/order': () => new Promise<Response>((resolve) => { answer = resolve; }) });
  await screen.findByText('Old rule');
  await user.click(screen.getByRole('button', { name: 'Edit order' }));
  const grip = screen.getByRole('button', { name: 'Move rule 3, Old rule' });
  grip.focus();
  rows().forEach((row, index) => { row.getBoundingClientRect = () => new DOMRect(0, index * 40, 600, 40); });
  await user.keyboard('[Space]');
  await user.keyboard('[ArrowUp]');
  await user.keyboard('[Space]');
  // The save is out: the same element is still there, marked idle, and nothing else can be moved.
  await waitFor(() => expect(sent(fetch, 'PUT')).toHaveLength(1));
  expect(grip).toBeInTheDocument();
  expect(grip).toHaveAttribute('data-disabled');
  expect(screen.getAllByRole('button', { name: /^Move rule/ })).toHaveLength(3);
  answer(jsonResponse(200, { order: [], version: '10' }));
  await waitFor(() => expect(onSaved).toHaveBeenCalled());
  await waitFor(() => expect(grip).not.toHaveAttribute('data-disabled'));
  expect(grip).toHaveFocus();
});

it('shows the rules after three tries even when the two reads never agree', async () => {
  const { fetch } = show({ '/api/v1/config': { ...config(), savedVersion: '8' } });
  await screen.findByText('LAN out, except the printers');
  expect(fetch.mock.calls.filter(([path]) => path === '/api/v1/config')).toHaveLength(3);
});

it('lets only the grips act while the order is unlocked, and says each rule\'s state in words', async () => {
  const user = userEvent.setup();
  show();
  await screen.findByText('Old rule');
  // A side that names nothing is any network; ports that name nothing are any.
  const third = within(rows()[2]).getAllByRole('cell');
  expect(third[3]).toHaveTextContent('any network');
  expect(third[5]).toHaveTextContent(/^any$/);
  await user.click(screen.getByRole('button', { name: 'Edit order' }));
  expect(screen.queryByRole('switch')).not.toBeInTheDocument();
  expect(within(rows()[0]).getAllByRole('cell')[1]).toHaveTextContent('on');
  expect(within(rows()[2]).getAllByRole('cell')[1]).toHaveTextContent('off');
  for (const name of ['Edit rule 1, LAN out, except the printers', 'Delete rule 1, LAN out, except the printers', 'Add rule']) expect(screen.getByRole('button', { name })).toBeDisabled();
  expect(screen.getByText(/Drag a rule by its grip to move it/)).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: 'Done' }));
  expect(screen.getByRole('switch', { name: 'Enable rule 1, LAN out, except the printers' })).toBeEnabled();
  expect(screen.getByRole('button', { name: 'Add rule' })).toBeEnabled();
});

it('names each side\'s except switch by its side, and says where a new rule goes', async () => {
  const user = userEvent.setup();
  show();
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  expect(within(panel).getByRole('switch', { name: /^From: except these addresses/ })).toBeDisabled();
  expect(within(panel).getByRole('switch', { name: /^To: except these addresses/ })).toBeDisabled();
  expect(within(panel).getByText(/A new rule is added at the bottom of the list/)).toBeInTheDocument();
});

it('edits a rule that names a zone the configuration no longer has, showing its ID uncoloured', async () => {
  const user = userEvent.setup();
  show({ '/api/v1/config/rules': list([rule('rul_gone', 'Gone zone', { from: side(['zon_gone']) })]) });
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, Gone zone' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit rule: Gone zone' });
  const pill = within(panel).getByText('zon_gone').closest<HTMLElement>('.mantine-Pill-root')!;
  expect(pill.style.background).toBe('');
});

it('hides dynamic aliases when rule side negation is enabled and disables negation when a dynamic alias is chosen', async () => {
  const user = userEvent.setup();
  show({
    '/api/v1/config': config({
      aliases: {
        addresses: [
          { id: 'adr_printers', name: 'printers', kind: 'group' },
          { id: 'adr_url', name: 'cf-feed', kind: 'url', url: 'https://www.cloudflare.com/ips-v4', refreshSeconds: 3600 },
          { id: 'adr_dns', name: 'vpn-dns', kind: 'hostnames', names: ['vpn.example.com'], refreshSeconds: 300 },
        ],
        ports: [{ id: 'svc_https', name: 'HTTPS', protocol: 'tcp' }],
      },
    }),
  });
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  const fromInput = within(panel).getByLabelText('From: addresses', { selector: 'input' });

  // Initially (not negated), dynamic aliases are selectable.
  await user.click(fromInput);
  let listbox = document.getElementById(fromInput.getAttribute('aria-controls')!)!;
  expect(within(listbox).getAllByRole('option', { hidden: true }).map((o) => o.textContent)).toContain('cf-feed');
  await user.click(within(listbox).getByRole('option', { name: 'cf-feed', hidden: true }));

  // Selecting a dynamic alias disables "From: except these addresses".
  const fromNot = within(panel).getByRole('switch', { name: /^From: except these addresses/ });
  expect(fromNot).toBeDisabled();
  expect(within(panel).getByText(/URL aliases, host-name aliases and pfBlockerNG's groups cannot be left out/)).toBeInTheDocument();

  // Replacing with a static alias enables negation; toggling negation hides dynamic aliases from the picker.
  const clearBtn = fromInput.closest('.mantine-MultiSelect-wrapper')?.querySelector('button[aria-label], button') as HTMLButtonElement | null;
  expect(clearBtn).not.toBeNull();
  await user.click(clearBtn!);
  await user.click(fromInput);
  listbox = document.getElementById(fromInput.getAttribute('aria-controls')!)!;
  await user.click(within(listbox).getByRole('option', { name: 'printers', hidden: true }));
  expect(fromNot).toBeEnabled();
  await user.click(fromNot);
  await user.click(fromInput);
  listbox = document.getElementById(fromInput.getAttribute('aria-controls')!)!;
  const negatedOptions = within(listbox).getAllByRole('option', { hidden: true }).map((o) => o.textContent);
  expect(negatedOptions).not.toContain('cf-feed');
  expect(negatedOptions).not.toContain('vpn-dns');

  // Clearing all addresses while negation is active resets negation and makes dynamic aliases selectable again.
  const clearPrinters = fromInput.closest('.mantine-MultiSelect-wrapper')?.querySelector('button[aria-label], button') as HTMLButtonElement | null;
  expect(clearPrinters).not.toBeNull();
  await user.click(clearPrinters!);
  expect(fromNot).not.toBeChecked();
  await user.click(fromInput);
  listbox = document.getElementById(fromInput.getAttribute('aria-controls')!)!;
  expect(within(listbox).getAllByRole('option', { hidden: true }).map((o) => o.textContent)).toContain('cf-feed');
});

it('disables rule side negation for a dynamic alias discovered via remote search', async () => {
  const user = userEvent.setup();
  show({
    '/api/v1/config/aliases/search': () => jsonResponse(200, {
      state: 'saved',
      savedVersion: '9',
      items: [
        { id: 'adr_remote_feed', name: 'remote-feed', kind: 'url', summary: 'https://lists.example/ips', score: 900, highlights: [{ text: 'remote-feed', match: true }] },
      ],
    }),
  });
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  const fromInput = within(panel).getByLabelText('From: addresses', { selector: 'input' });
  await user.type(fromInput, 'remote');
  const listbox = document.getElementById(fromInput.getAttribute('aria-controls')!)!;
  const opt = await within(listbox).findByRole('option', { name: /remote-feed/, hidden: true });
  await user.click(opt);
  expect(within(panel).getByRole('switch', { name: /^From: except these addresses/ })).toBeDisabled();
  expect(within(panel).getByText(/URL aliases, host-name aliases and pfBlockerNG's groups cannot be left out/)).toBeInTheDocument();
});

const ipList = (id: string, name: string, family: string, more: Record<string, unknown> = {}) => ({ id, name, family, enabled: true, action: 'alias', ...more });
const ipLists = [ipList('ipl_4', 'Partners', 'ipv4'), ipList('ipl_6', 'Partners', 'ipv6'), ipList('ipl_off', 'Paused', 'ipv4', { enabled: false }), ipList('ipl_deny', 'Abuse', 'ipv4', { action: 'deny' })];
const withLists = { '/api/v1/config': config({ pfblockerng: { ipLists } }) };
const options = (input: HTMLElement) => within(document.getElementById(input.getAttribute('aria-controls')!)!).getAllByRole('option', { hidden: true }).map((o) => o.textContent);

it('says in words which addresses of a rule are pfBlockerNG lists, also one that is off, and that a deleted one is unknown', async () => {
  const user = userEvent.setup();
  show({ ...withLists, '/api/v1/config/rules': list([rule('rul_l', 'Lists', { from: side([], ['ipl_4', 'ipl_6', 'ipl_off']), to: side([], ['combined:deny', 'ipl_gone']) })]) });
  await screen.findByText('Lists');
  const cells = within(rows()[0]).getAllByRole('cell');
  expect(cells[3]).toHaveTextContent('Partners (pfBlockerNG IPv4 group)Partners (pfBlockerNG IPv6 group)Paused (pfBlockerNG IPv4 group)');
  expect(cells[4]).toHaveTextContent('All Deny groups of pfBlockerNGunknown alias');
  // The words count in the filter, as everything the row shows.
  await user.type(screen.getByLabelText('Filter rules'), 'ipv6 combined');
  expect(screen.queryAllByRole('row')).toHaveLength(1);
  await user.clear(screen.getByLabelText('Filter rules'));
  await user.type(screen.getByLabelText('Filter rules'), 'pfblockerng ipv6');
  expect(rows()).toHaveLength(1);

  await user.click(screen.getByRole('button', { name: 'Edit rule 1, Lists' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit rule: Lists' });
  for (const name of ['Paused (pfBlockerNG IPv4 group)', 'All Deny groups of pfBlockerNG']) expect(within(panel).getByText(name, { selector: 'span' })).toBeInTheDocument();
  expect(within(panel).getByText(/ipl_gone/, { selector: 'span' })).toBeInTheDocument();
  for (const name of [/^From: except/, /^To: except/]) expect(within(panel).getByRole('switch', { name })).toBeDisabled();
});

it('offers the alias lists that are on, but none while the rule leaves its addresses out', async () => {
  const user = userEvent.setup({ delay: null });
  const found = { id: 'ipl_new', name: 'Partly', kind: 'list', family: 'ipv6', summary: '', score: 900, highlights: [{ text: 'Part', match: true }, { text: 'ly', match: false }] };
  const { fetch } = show({ ...withLists, '/api/v1/config/aliases/search': () => jsonResponse(200, { state: 'saved', savedVersion: '9', items: [found] }) });
  const searches = () => fetch.mock.calls.map(([url]) => String(url)).filter((url) => url.includes('/aliases/search'));
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  const from = within(panel).getByLabelText('From: addresses', { selector: 'input' });
  await user.click(from);
  expect(options(from)).toEqual(['printers', 'Partners (pfBlockerNG IPv4 group)', 'Partners (pfBlockerNG IPv6 group)']);
  // One found by a search says what it is in the results, and once chosen.
  await user.type(from, 'part');
  await waitFor(() => expect(options(from)).toEqual(['PartlypfBlockerNG IPv6 group']));
  expect(searches()).toEqual([expect.stringContaining('lists=true')]);
  await user.click(within(document.getElementById(from.getAttribute('aria-controls')!)!).getByRole('option', { hidden: true }));
  expect(await within(panel).findByText('Partly (pfBlockerNG IPv6 group)', { selector: 'span' })).toBeInTheDocument();
  expect(within(panel).getByRole('switch', { name: /^From: except/ })).toBeDisabled();

  const to = within(panel).getByLabelText('To: addresses', { selector: 'input' });
  await user.click(to);
  await user.click(within(document.getElementById(to.getAttribute('aria-controls')!)!).getByRole('option', { name: 'printers', hidden: true }));
  await user.click(within(panel).getByRole('switch', { name: /^To: except/ }));
  await user.click(to);
  expect(options(to)).toEqual(['printers']);
  await user.type(to, 'part');
  await waitFor(() => expect(searches()).toHaveLength(2));
  expect(searches()[1]).not.toContain('lists');
});

it('offers the combined lists that are turned on, and names one a search finds', async () => {
  const user = userEvent.setup({ delay: null });
  const found = { id: 'combined:deny', name: 'pfBlockerNG deny', kind: 'list', summary: '', score: 900, highlights: [{ text: 'pfBlockerNG deny', match: true }] };
  show({
    '/api/v1/config': config({ pfblockerng: { ipLists, ipSettings: { combined: ['deny'] } } }),
    '/api/v1/config/aliases/search': () => jsonResponse(200, { state: 'saved', savedVersion: '9', items: [found] }),
  });
  await user.click(await screen.findByRole('button', { name: 'Add rule' }));
  const panel = await screen.findByRole('dialog', { name: 'Add rule' });
  const from = within(panel).getByLabelText('From: addresses', { selector: 'input' });
  await user.click(from);
  expect(options(from)).toEqual(['printers', 'Partners (pfBlockerNG IPv4 group)', 'Partners (pfBlockerNG IPv6 group)', 'All Deny groups of pfBlockerNG']);
  await user.type(from, 'deny');
  await waitFor(() => expect(options(from)).toEqual(['All Deny groups of pfBlockerNG']));
  await user.click(within(document.getElementById(from.getAttribute('aria-controls')!)!).getByRole('option', { hidden: true }));
  expect(await within(panel).findByText('All Deny groups of pfBlockerNG', { selector: 'span' })).toBeInTheDocument();
});

it('shows what each rule matched, and what the default policy dropped', async () => {
  show({ '/api/v1/status/rule-counters': {
    rules: { rul_a: { packets: 1, bytes: 1024, connectionPackets: 1999, connectionBytes: 1024 }, rul_c: { packets: 1, bytes: 10, attempts: 0, connectionPackets: 99, connectionBytes: 990 } },
    policies: { input: { packets: 7, bytes: 420, attempts: 3 } },
    totals: { blocked: { packets: 7, bytes: 420, attempts: 3 }, allowed: { packets: 1, bytes: 1024, connectionPackets: 1999, connectionBytes: 1024 } },
  } }, ['configuration.read', 'status.read']);
  await screen.findByText('LAN out, except the printers');
  expect(screen.getByRole('columnheader', { name: 'Matched' })).toBeInTheDocument();
  // An allow rule's traffic is its connections' whole traffic.
  await waitFor(() => expect(within(rows()[0]).getAllByRole('cell')[7]).toHaveTextContent('Packets 2,000Bytes 2.0 KiB'));
  // A rule the counters do not name has matched nothing.
  expect(within(rows()[1]).getAllByRole('cell')[7]).toHaveTextContent('Packets 0Bytes 0 B');
  // A refusal counts its attempts, and keeps the traffic it allowed before its action changed.
  expect(within(rows()[2]).getAllByRole('cell')[7]).toHaveTextContent('Attempts (est.) 0Packets 100Bytes 1000 B');
  const policy = screen.getByRole('region', { name: 'Dropped by the default policy' });
  expect(within(policy).getByRole('row', { name: /To this firewall/ })).toHaveTextContent('Attempts (est.) 3Packets 7Bytes 420 B');
  expect(within(policy).getByRole('row', { name: /Between networks/ })).toHaveTextContent('Attempts (est.) 0Packets 0Bytes 0 B');
});

it('lists the rules without counters when they are unavailable', async () => {
  show({ '/api/v1/status/rule-counters': jsonResponse(503, { error: { code: 'STATUS_UNAVAILABLE', message: 'unavailable' } }) }, ['configuration.read', 'status.read']);
  await screen.findByText('LAN out, except the printers');
  expect(screen.queryByRole('columnheader', { name: 'Matched' })).not.toBeInTheDocument();
});

it('never asks for the counters without status.read', async () => {
  const { fetch } = show({ '/api/v1/status/rule-counters': { rules: {}, policies: {}, totals: { blocked: { packets: 0, bytes: 0 }, allowed: { packets: 0, bytes: 0 } } } });
  await screen.findByText('LAN out, except the printers');
  expect(fetch.mock.calls.some(([path]) => path === '/api/v1/status/rule-counters')).toBe(false);
  expect(screen.queryByRole('columnheader', { name: 'Matched' })).not.toBeInTheDocument();
});

const ruledList = (id: string, name: string, action: string, more: Record<string, unknown> = {}) => ({ id, name, enabled: true, family: 'ipv4', action, inbound: {}, ...more });
const ruledLists = [
  ruledList('ipl_z', 'Zeta', 'deny'),
  ruledList('ipl_a', 'Alpha', 'deny', { inbound: { zones: [wan] } }),
  ruledList('ipl_p', 'DNS', 'permit', { inbound: undefined, outbound: {} }),
  ruledList('ipl_m', 'Watch', 'match', { outbound: {}, log: false }),
  ruledList('ipl_6', 'Alpha', 'deny', { family: 'ipv6' }),
  ruledList('ipl_off', 'Off', 'deny', { enabled: false }),
  ruledList('ipl_alias', 'Mine', 'alias', { inbound: undefined }),
];
const placed = (place?: string) => config({ pfblockerng: { ipLists: ruledLists, ipSettings: place ? { place } : {} } });
const listNames = (region: HTMLElement) => within(region).getAllByRole('row').slice(1).map((row) => within(row).getByRole('link').textContent);

it('shows the rules of the lists that are on, before the own rules in Core\'s order, with what each holds and matched', async () => {
  show({
    '/api/v1/config': placed(),
    '/api/v1/status/rule-counters': {
      rules: { 'list:ipl_a': { packets: 7, bytes: 700 } }, policies: {}, totals: {},
      sets: { pfB_Alpha_v4: { list: 'ipl_a', entries: 2500, packets: 7, bytes: 700 }, pfB_Zeta_v4: { list: 'ipl_z', entries: 0, packets: 0, bytes: 0 }, pfB_Watch_v4: { list: 'ipl_m', entries: null, packets: 3, bytes: 90 } },
    },
  }, ['configuration.read', 'status.read']);
  const before = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  // Match first, then Permit, then Deny; each by the set's resource, ip-set/<name>/<family>.
  expect(listNames(before)).toEqual(['Watch', 'DNS', 'Alpha', 'Alpha', 'Zeta']);
  expect(screen.queryByRole('region', { name: 'pfBlockerNG groups, after your rules' })).toBeNull();
  expect(within(before).getByRole('link', { name: 'Alpha, IPv4' })).toHaveAttribute('href', '/pfblockerng/ip?family=ipv4&list=ipl_a');
  await waitFor(() => expect(within(before).getAllByRole('row')[3]).toHaveTextContent('2,500 entries'));
  const [, watch, dns, alpha, alpha6, zeta] = within(before).getAllByRole('row');
  expect(alpha).toHaveTextContent(/Inbound by\s*zone wan/);
  expect(alpha).toHaveTextContent(/Packets\s*7/);
  expect(watch).toHaveTextContent('Entries unknown');
  expect(within(watch).getByText('not logged')).toBeInTheDocument();
  expect(within(alpha).queryByText('not logged')).toBeNull();
  expect(watch).toHaveTextContent('Since the rules were last loaded');
  expect(zeta).toHaveTextContent('Empty: matches nothing yet');
  expect(dns).toHaveTextContent('Not in the firewall yet');
  expect(alpha6).toHaveTextContent('IPv6');
});

it('shows CrowdSec\'s block rules ahead of the Deny groups, with what both its sets hold', async () => {
  const crowdsec = { enabled: true, url: 'http://192.0.2.10:8080', key: { secret: 'ck', isSet: true } };
  show({
    '/api/v1/config': config({ pfblockerng: { ipLists: ruledLists, ipSettings: { crowdsec } } }),
    '/api/v1/status/rule-counters': {
      rules: { 'list:crowdsec': { packets: 9, bytes: 900 } }, policies: {}, totals: {},
      sets: { crowdsec_v4: { list: 'crowdsec', entries: 1000, packets: 5, bytes: 500 }, crowdsec_v6: { list: 'crowdsec', entries: 200, packets: 4, bytes: 400 } },
    },
  }, ['configuration.read', 'status.read']);
  const before = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  expect(listNames(before)).toEqual(['Watch', 'DNS', 'CrowdSec', 'Alpha', 'Alpha', 'Zeta']);
  expect(within(before).getByRole('link', { name: 'CrowdSec, IPv4 and IPv6' })).toHaveAttribute('href', '/pfblockerng/ip?tab=crowdsec');
  const row = within(before).getAllByRole('row')[3];
  await waitFor(() => expect(row).toHaveTextContent('1,200 entries'));
  expect(row).toHaveTextContent(/Inbound by\s*any uplink/);
  expect(row).toHaveTextContent(/Outbound by\s*any uplink/);
  expect(row).toHaveTextContent(/Packets\s*9/);
});

it.each([true, false])('shows CrowdSec\'s rules without a group, where the Deny groups would stand, and none while it is off (on: %s)', async (on) => {
  const crowdsec = (enabled: boolean, place?: string) => config({ pfblockerng: { ipSettings: { ...(place ? { place } : {}), crowdsec: { enabled, url: 'http://192.0.2.10:8080', key: { secret: 'ck', isSet: true } } } } });
  show({ '/api/v1/config': crowdsec(on, 'ownBeforeDeny') });
  await screen.findByText('LAN out, except the printers');
  expect(screen.queryByRole('region', { name: 'pfBlockerNG groups, before your rules' })).toBeNull();
  const after = screen.queryByRole('region', { name: 'pfBlockerNG groups, after your rules' });
  expect(after ? listNames(after) : []).toEqual(on ? ['CrowdSec'] : []);
});

it('leads from a group that logs to its packets in the firewall log', async () => {
  const crowdsec = { enabled: true, url: 'http://192.0.2.10:8080', key: { secret: 'ck', isSet: true } };
  show({ '/api/v1/config': config({ pfblockerng: { ipLists: ruledLists, ipSettings: { crowdsec } } }) }, ['configuration.read', 'logs.read']);
  const before = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  expect(within(before).getByRole('link', { name: 'Logged packets of Alpha, IPv6' })).toHaveAttribute('href', '/system/logs?source=firewall&rule=ipl_6&period=all');
  expect(within(before).queryByRole('link', { name: /Logged packets of Watch/ })).not.toBeInTheDocument();
  // CrowdSec's rules log nothing while its switch is off.
  expect(within(before).getByRole('link', { name: 'CrowdSec, IPv4 and IPv6' })).toBeInTheDocument();
  expect(within(before).queryByRole('link', { name: /Logged packets of CrowdSec/ })).not.toBeInTheDocument();
});

it('leads from CrowdSec to its packets in the firewall log while its switch for logging is on', async () => {
  const crowdsec = { enabled: true, url: 'http://192.0.2.10:8080', key: { secret: 'ck', isSet: true }, log: true };
  show({ '/api/v1/config': config({ pfblockerng: { ipLists: ruledLists, ipSettings: { crowdsec } } }) }, ['configuration.read', 'logs.read']);
  const before = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  expect(within(before).getByRole('link', { name: 'Logged packets of CrowdSec, IPv4 and IPv6' })).toHaveAttribute('href', '/system/logs?source=firewall&rule=crowdsec&period=all');
  expect(within(within(before).getByRole('row', { name: /CrowdSec/ })).queryByText('not logged')).toBeNull();
  cleanup();
  // With the switch off, its row says so, as a group's does.
  show({ '/api/v1/config': config({ pfblockerng: { ipSettings: { crowdsec: { ...crowdsec, log: undefined } } } }) }, ['configuration.read', 'logs.read']);
  const off = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  expect(within(within(off).getByRole('row', { name: /CrowdSec/ })).getByText('not logged')).toBeInTheDocument();
  expect(within(off).queryByRole('link', { name: /^Logged packets/ })).toBeNull();
});

it('leads from a rule and a default policy that log to their packets in the firewall log', async () => {
  const counters = { '/api/v1/status/rule-counters': { rules: {}, policies: {}, totals: {} } };
  const links = async (value: Record<string, unknown>, capabilities: string[]) => {
    const { unmount } = show({ ...counters, '/api/v1/config': config(value) }, ['configuration.read', 'status.read', ...capabilities]);
    await screen.findByRole('region', { name: 'Dropped by the default policy' });
    const found = screen.queryAllByRole('link', { name: /^Logged packets/ }).map((link) => [link.getAttribute('aria-label'), link.getAttribute('href')]);
    unmount();
    return found;
  };
  const logs = { firewall: { defaultPolicy: true } };
  const own = ['Logged packets of rule 2, DNS to the firewall', '/system/logs?source=firewall&rule=rul_b&period=all'];
  expect(await links({ logs }, ['logs.read'])).toEqual([
    own,
    ['Logged packets of Default policy, to this firewall', '/system/logs?source=firewall&rule=policy%3Ainput&period=all'],
    ['Logged packets of Default policy, between networks', '/system/logs?source=firewall&rule=policy%3Aforward&period=all'],
  ]);
  expect(await links({}, ['logs.read'])).toEqual([own]);
  expect(await links({ logs }, [])).toEqual([]);
});

it('colors the action of a rule and not that of a list', async () => {
  show({ '/api/v1/config': placed() });
  const lists = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  expect([...within(lists).getAllByText('Deny'), within(lists).getByText('Permit'), within(lists).getByText('Match')].map(badgeColor)).toEqual(['gray', 'gray', 'gray', 'gray', 'gray']);
  expect(badgeColor(screen.getByText('drop'))).toBe('red');
});

it('puts the lists apart from the own rules by their place, and shows a viewer no counts it may not read', async () => {
  show({ '/api/v1/config': placed('ownBeforeDeny') });
  const before = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  expect(listNames(before)).toEqual(['Watch', 'DNS']);
  expect(listNames(screen.getByRole('region', { name: 'pfBlockerNG groups, after your rules' }))).toEqual(['Alpha', 'Alpha', 'Zeta']);
  expect(within(before).queryByRole('columnheader', { name: 'In the firewall' })).toBeNull();
});

it('keeps only the Match lists before the own rules when the own rules come first', async () => {
  show({ '/api/v1/config': placed('ownFirst') });
  expect(listNames(await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' }))).toEqual(['Watch']);
  expect(listNames(screen.getByRole('region', { name: 'pfBlockerNG groups, after your rules' }))).toEqual(['DNS', 'Alpha', 'Alpha', 'Zeta']);
});

it('shows no lists\' rules without lists that have one', async () => {
  show({ '/api/v1/config': config({ pfblockerng: { ipLists: [ruledLists[5], ruledLists[6]] } }) });
  await screen.findByText('LAN out, except the printers');
  expect(screen.queryByRole('region', { name: /pfBlockerNG groups/ })).toBeNull();
});

it('puts the port forwards after the lists placed before them, as the filter has them', async () => {
  show({ '/api/v1/config': placed() });
  const before = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  expect(screen.getByRole('region', { name: 'Before any rule' })).not.toHaveTextContent('Port forwards');
  const forwards = screen.getByText('Port forwards that let their own traffic in: 1.');
  expect(before.compareDocumentPosition(forwards) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(within(before).getByRole('link', { name: 'pfBlockerNG › IP' })).toHaveAttribute('href', '/pfblockerng/ip');
});

it('does not say all is dropped without own rules when lists after them still allow', async () => {
  show({ '/api/v1/config/rules': list([]), '/api/v1/config': placed('ownFirst') });
  expect(await screen.findByText('No rule is saved.')).toBeInTheDocument();
  expect(screen.queryByText(/Traffic between networks is dropped/)).toBeNull();
  expect(screen.getByText('Everything else is dropped.')).toBeInTheDocument();
});

it('shows where a list\'s rule is narrowed in each direction, a dash for a list not held, and the family in its link', async () => {
  show({
    '/api/v1/config': config({ pfblockerng: { ipLists: [
      ruledList('ipl_n', 'Narrow', 'deny', { inbound: { zones: [wan], addresses: ['adr_printers'], not: true, ports: ['svc_https'] }, outbound: {} }),
    ] } }),
    '/api/v1/status/rule-counters': { rules: {}, policies: {}, totals: {}, sets: {} },
  }, ['configuration.read', 'status.read']);
  const before = await screen.findByRole('region', { name: 'pfBlockerNG groups, before your rules' });
  await waitFor(() => expect(within(before).getAllByRole('row')[1]).toHaveTextContent('Not in the firewall yet'));
  const row = within(before).getAllByRole('row')[1];
  expect(within(row).getAllByRole('cell')[0]).toHaveTextContent(/^Deny\s*Inbound by\s*zone wan\s*wan\s*to\s*not\s*printers\s*HTTPS\s*Outbound by\s*any uplink$/);
  expect(within(row).getAllByRole('cell')[3]).toHaveTextContent('—');
  expect(within(row).getByRole('link', { name: 'Narrow, IPv4' })).toBeInTheDocument();
  // A viewer is not sent to change the lists.
  expect(before).not.toHaveTextContent('Change a group on');
});

it('says an inbound Permit list only lets traffic through, and that the firewall\'s own connections meet the outbound groups first', async () => {
  show({ '/api/v1/config': config({ pfblockerng: { ipLists: [ruledList('ipl_in', 'Partners', 'permit', { outbound: {} })], ipSettings: { place: 'ownFirst' } } }) });
  const after = await screen.findByRole('region', { name: 'pfBlockerNG groups, after your rules' });
  expect(within(after).getByRole('row', { name: /Partners/ })).toHaveTextContent("it never opens the firewall's own services");
  expect(after).toHaveTextContent(/Connections this firewall opens itself meet the outbound groups first/);
});

const schedules = [{ id: 'sch_night', name: 'Night', ranges: [{ weekdays: [1, 2, 3, 4, 5, 6, 7], start: '22:00', end: '06:00' }] }, { id: 'sch_day', name: 'Day', ranges: [{ weekdays: [1, 2, 3, 4, 5, 6, 7], start: '06:00', end: '22:00' }] }];
const scheduleList = (...more: typeof schedules) => ({ state: 'saved', savedVersion: '9', items: [...schedules, ...more].map((value) => ({ value, version: '9' })) });

it('says which Schedule a rule follows and whether it is active now, and finds the rule by it', async () => {
  vi.useFakeTimers({ now: new Date('2026-12-18T21:30:00Z'), toFake: ['Date'] });
  try {
    const user = userEvent.setup();
    show({ '/api/v1/config': config({ schedules, clock: { timeZone: 'Europe/Amsterdam' } }), '/api/v1/config/rules': list([rule('rul_a', 'Bedtime', { schedule: 'sch_night' }), rule('rul_b', 'Homework', { schedule: 'sch_day' }), rule('rul_c', 'LAN out')]) });
    await screen.findByText('Bedtime');
    expect(rows()[0]).toHaveTextContent('Schedule: Night, active now');
    expect(rows()[1]).toHaveTextContent('Schedule: Day, not active now');
    expect(rows()[2]).not.toHaveTextContent('Schedule');
    await user.type(screen.getByRole('textbox', { name: 'Filter rules' }), 'night');
    expect(rows()).toHaveLength(1);
  } finally {
    vi.useRealTimers();
  }
});

it('gives a rule a Schedule, keeps its connections, and takes the schedule away', async () => {
  const user = userEvent.setup();
  const { fetch } = show({ '/api/v1/config': config({ schedules }), '/api/v1/config/rules': list([rule('rul_a', 'LAN out')]), '/api/v1/config/schedules': scheduleList(), 'PUT /api/v1/config/rules/rul_a': () => jsonResponse(200, { value: rule('rul_a', 'LAN out'), version: '10' }) });
  const edit = async (schedule: string, more?: (panel: HTMLElement) => Promise<void>) => {
    await user.click(await screen.findByRole('button', { name: 'Edit rule 1, LAN out' }));
    const panel = await screen.findByRole('dialog', { name: 'Edit rule: LAN out' });
    expect(within(panel).queryByRole('switch', { name: /^Close open connections too/ })).not.toBeInTheDocument();
    await user.click(within(panel).getByRole('combobox', { name: 'Schedule' }));
    await user.click(await screen.findByRole('option', { name: schedule }));
    await more?.(panel);
    await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit rule: LAN out' })).not.toBeInTheDocument());
    return JSON.parse(String(sent(fetch, 'PUT').at(-1)![1]?.body)) as unknown;
  };
  const plain = { ...rule('rul_a', 'LAN out'), id: undefined };
  // Connections end with the schedule unless the person says no.
  expect(await edit('Night', async (panel) => { expect(within(panel).getByRole('switch', { name: /^Close open connections too/ })).toBeChecked(); })).toEqual({ ...plain, schedule: 'sch_night' });
  expect(await edit('Day', (panel) => user.click(within(panel).getByRole('switch', { name: /^Close open connections too/ })))).toEqual({ ...plain, schedule: 'sch_day', cutConnections: false });
  expect(await edit('Always')).toEqual(plain);
});

it('keeps a stored choice to close connections, as a save that changes nothing else would wait for an apply', async () => {
  const user = userEvent.setup();
  const { fetch } = show({ '/api/v1/config': config({ schedules }), '/api/v1/config/rules': list([rule('rul_a', 'LAN out', { schedule: 'sch_night', cutConnections: true })]), 'PUT /api/v1/config/rules/rul_a': { value: rule('rul_a', 'LAN out'), version: '10' } });
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, LAN out' }));
  await user.click(within(await screen.findByRole('dialog', { name: 'Edit rule: LAN out' })).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(sent(fetch, 'PUT')).toHaveLength(1));
  expect(JSON.parse(String(sent(fetch, 'PUT')[0]![1]?.body))).toMatchObject({ schedule: 'sch_night', cutConnections: true });
});

it('offers a Schedule that was added while the rule is open', async () => {
  const user = userEvent.setup();
  show({ '/api/v1/config': config({ schedules }), '/api/v1/config/rules': list([rule('rul_a', 'LAN out')]), '/api/v1/config/schedules': scheduleList({ ...schedules[0]!, id: 'sch_new', name: 'Exam week' }) });
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, LAN out' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit rule: LAN out' });
  await user.click(within(panel).getByRole('combobox', { name: 'Schedule' }));
  await screen.findByRole('option', { name: 'Exam week' });
  expect(screen.getAllByRole('option').map((option) => option.textContent)).toEqual(['Always', 'Day', 'Exam week', 'Night']);
  await user.click(screen.getByRole('option', { name: 'Exam week' }));
  expect(within(panel).getByRole('switch', { name: /^Close open connections too/ })).toBeChecked();
});

it('says which connections close for each action, and shows a refused schedule beside its field', async () => {
  const user = userEvent.setup();
  show({ '/api/v1/config': config({ schedules }), '/api/v1/config/schedules': scheduleList(), '/api/v1/config/rules': list([rule('rul_a', 'LAN out', { schedule: 'sch_night' })]),
    'PUT /api/v1/config/rules/rul_a': () => jsonResponse(400, { error: { code: 'VALIDATION_FAILED', message: 'Invalid.', details: [{ path: '/schedule', message: 'Expected an existing schedule.' }] } }) });
  await user.click(await screen.findByRole('button', { name: 'Edit rule 1, LAN out' }));
  const panel = await screen.findByRole('dialog', { name: 'Edit rule: LAN out' });
  const close = within(panel).getByRole('switch', { name: /^Close open connections too/ });
  expect(close).toHaveAccessibleDescription(/^When the schedule ends, connections that this rule let through are closed/);
  await user.click(within(panel).getByRole('radio', { name: /drop/i }));
  expect(close).toHaveAccessibleDescription(/^When the schedule starts, connections that are already open and that this rule blocks are closed/);
  await user.click(within(panel).getByRole('button', { name: 'Save rule' }));
  await waitFor(() => expect(within(panel).getByRole('combobox', { name: 'Schedule' })).toHaveAccessibleDescription(/Expected an existing schedule\./));
});
