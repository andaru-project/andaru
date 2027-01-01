// Walks a built web UI in a real browser against a running engine: a deep link, sign-in, the menus, the keyboard's
// way past the menu, back and forward, a reload, rows of tabs at a phone's width, redirects and sign-out. No CI job runs it; it is for a person or an agent that changed the UI.
//
// The browser opens the box's own address, as the engine accepts a sign-in only there, and gets the pages from the
// build on this machine (ANDARU_DIST) under the content security policy andaru-web gives them; only /api/ reaches the
// box. It signs in and out and reads: it saves nothing. The account's language must be English, its dashboard must
// show the System card, and the box must have no upgrade question open, which would take the dashboard's place.
//
// An installation signs its first certificate itself, and a browser cannot check that one. With ANDARU_FINGERPRINT the
// walk talks only to the box that has that certificate, and sends the password to no other. Without it the password
// goes to whoever answers at the address: walk a box whose password is for tests, over a network or a tunnel that is
// trusted.
//
//   npm run build
//   npm install --no-save playwright-core@1.66.1 && npx playwright-core install chromium
//   ANDARU_URL=https://<box>:8443 ANDARU_PASSWORD_FILE=<file> node scripts/walk.mjs [--allow-changes] [directory for screenshots]
//
// The walk only reads. Besides the sign-in, the sign-out and the requests the engine knows to change nothing, a
// request that could change the box (any method but GET and HEAD) is not sent, and fails the step that made it.
// --allow-changes sends them: only for a walk whose added steps are meant to change a box that may be changed. A
// request to another address than the box's is never sent.
//
// ANDARU_URL            the address the box's web interface answers at
// ANDARU_PASSWORD_FILE  a file outside the repository that holds the password
// ANDARU_LOGIN          the account; admin when absent
// ANDARU_FINGERPRINT    the SHA-256 fingerprint of the box's certificate, as the box's console shows it; needs openssl
// ANDARU_CONNECT        host:port to connect to in place of ANDARU_URL's, for a box behind a tunnel
// ANDARU_DIST           the build to walk; web/dist when absent, and the box's own pages when empty
// ANDARU_CHROMIUM       the browser to run, when it is not the one playwright-core installs
//
// Each step waits for its address and heading, takes a screenshot, and fails on a console error or warning, a page
// error, a request that failed or an answer of 400 or more. The screenshots show the box: they go to a new directory
// for temporary files unless one is named, and a directory inside the repository is refused. Copy the file to add the steps of the screen you changed.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { isIP } from 'node:net';
import { tmpdir } from 'node:os';
import { extname, join, normalize, resolve, sep } from 'node:path';
import process from 'node:process';
import { connect, createServer } from 'node:tls';
import { fileURLToPath } from 'node:url';

const usage = `Usage: ANDARU_URL=https://<box>:8443 ANDARU_PASSWORD_FILE=<file> node scripts/walk.mjs [--allow-changes] [directory for screenshots]

Walks a build of the web UI in a browser against the box at ANDARU_URL, which must be https. It only reads: besides
the sign-in, the sign-out and the requests the engine knows to change nothing, a request that could change the box is
not sent, and fails its step. It checks the box's certificate only with ANDARU_FINGERPRINT, the certificate's SHA-256
fingerprint: without it, use a password that is for tests.

  --allow-changes  send such requests; only when the walk's steps are meant to change a box that may be changed
  --help           show this

The top of the file lists the other settings.`;
const flags = process.argv.slice(2).filter((a) => a.startsWith('-'));
const [shotsArgument] = process.argv.slice(2).filter((a) => !a.startsWith('-'));
const { ANDARU_URL, ANDARU_PASSWORD_FILE, ANDARU_LOGIN = 'admin', ANDARU_CONNECT, ANDARU_FINGERPRINT, ANDARU_CHROMIUM } = process.env;
if (flags.includes('--help')) {
  console.log(usage);
  process.exit(0);
}
if (!ANDARU_URL || !ANDARU_PASSWORD_FILE || flags.some((f) => f !== '--allow-changes')) {
  console.error(usage);
  process.exit(2);
}
const allowChanges = flags.includes('--allow-changes');
const { chromium } = await import('playwright-core').catch(() => {
  console.error('playwright-core is not installed: npm install --no-save playwright-core@1.66.1 && npx playwright-core install chromium');
  process.exit(2);
});
const box = new URL(ANDARU_URL);
if (box.protocol !== 'https:') {
  console.error('ANDARU_URL must be https: the walk sends the password there.');
  process.exit(2);
}
// "" walks the box's own pages.
const dist = process.env.ANDARU_DIST === '' ? '' : resolve(process.env.ANDARU_DIST ?? fileURLToPath(new URL('../dist', import.meta.url)));
if (dist && !existsSync(join(dist, 'index.html'))) {
  console.error(`${dist} holds no build: npm run build`);
  process.exit(2);
}
const repository = fileURLToPath(new URL('../..', import.meta.url));
const shots = shotsArgument ? resolve(shotsArgument) : mkdtempSync(join(tmpdir(), 'andaru-walk-'));
if ((shots + sep).startsWith(repository)) {
  console.error(`${shots} is inside the repository: the screenshots show the box, name a directory outside it.`);
  process.exit(2);
}
mkdirSync(shots, { recursive: true });
// A wait that never ends fails after this long; it decides nothing else.
const patience = 15000;

// The policy of internal/web, whose index carries a nonce for its styles.
const csp = "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'";
const types = { '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.html': 'text/html', '.json': 'application/json', '.txt': 'text/plain' };

const problems = [];
// What the walk sends besides reads: the sign-in and the sign-out, and the POSTs that change nothing
// (changesNothing in internal/engine/update_trial.go), among them the question every page asks about an upgrade.
const sentAlways = ['/api/v1/session', '/api/v1/config/upgrade/preview', '/api/v1/restores/preview', '/api/v1/traffic/simulate', '/api/v1/vpn/wireguard/keypair'];

// serve answers every request but the API's from the build, as andaru-web does, and lets only reads, the sign-in and
// the sign-out through to the box unless changes are allowed. Nothing goes to another address: the build under test
// fills in the password.
async function serve(route) {
  const { origin, pathname } = new URL(route.request().url());
  const method = route.request().method();
  const reads = method === 'GET' || method === 'HEAD';
  if (origin !== box.origin) {
    // A data: or blob: address stays in the browser.
    if (origin === 'null') return route.continue();
    problems.push(`not sent, as it leaves the box: ${method} ${origin}${pathname}`);
    return route.abort();
  }
  if (pathname.startsWith('/api/') || !dist) {
    if (allowChanges || reads || sentAlways.includes(pathname)) return route.continue();
    problems.push(`not sent, as the walk only reads: ${method} ${pathname}`);
    return route.abort();
  }
  // andaru-web answers so too.
  if (!reads) return route.fulfill({ status: 405 });
  const file = join(dist, normalize(pathname));
  if (pathname !== '/' && file.startsWith(dist + sep) && existsSync(file) && statSync(file).isFile()) {
    return route.fulfill({ body: readFileSync(file), headers: { 'Content-Type': types[extname(file)] ?? 'application/octet-stream', 'Content-Security-Policy': csp, 'X-Content-Type-Options': 'nosniff' } });
  }
  const nonce = randomBytes(16).toString('base64');
  return route.fulfill({
    body: readFileSync(join(dist, 'index.html'), 'utf8').replaceAll('ANDARU_CSP_NONCE', nonce),
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': csp.replace("style-src 'self'", `style-src 'self' 'nonce-${nonce}'`) },
  });
}

const phone = { width: 390, height: 844 };
const desktop = { width: 1440, height: 900 };

const bare = (name) => name.replace(/^\[|\]$/g, '');

// relay stands between the browser and the box, as the browser cannot pin a certificate: Chromium's list of accepted
// keys also takes a server that only sends the box's certificate along with its own. It checks the certificate of the
// box on every connection before it passes anything on, and returns its port.
async function relay(pin) {
  const wanted = pin.replace(/[:\s]/g, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(wanted)) stop('ANDARU_FINGERPRINT must be a SHA-256 fingerprint: 64 hex digits, with or without colons.');
  const [, host, port = box.port || '443'] = /^(\[.+\]|[^:]+)(?::(\d+))?$/.exec(ANDARU_CONNECT || box.host) ?? stop('ANDARU_CONNECT must be host:port, with an IPv6 address in brackets.');
  const reach = () => new Promise((done, fail) => {
    const socket = connect({ host: bare(host), port: Number(port), servername: isIP(bare(box.hostname)) ? '' : box.hostname, rejectUnauthorized: false, timeout: patience }, () => {
      socket.setTimeout(0);
      const { fingerprint256 } = socket.getPeerX509Certificate();
      if (fingerprint256.replaceAll(':', '').toLowerCase() === wanted) return done(socket);
      socket.destroy(new Error(`another certificate than ANDARU_FINGERPRINT says: ${fingerprint256}`));
    });
    socket.on('error', fail).on('timeout', () => socket.destroy(new Error('no answer')));
  });
  await reach().then((socket) => socket.destroy(), (e) => stop(`${host}:${port}: ${e.message}. No password was sent.`));

  // The browser accepts any certificate, and reaches only this relay.
  const own = mkdtempSync(join(tmpdir(), 'andaru-relay-'));
  const [key, cert] = [join(own, 'key'), join(own, 'cert')];
  let identity;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=andaru-walk', '-keyout', key, '-out', cert], { stdio: 'ignore' });
    identity = { key: readFileSync(key), cert: readFileSync(cert) };
  } catch (e) {
    problems.push(e.message);
  }
  rmSync(own, { recursive: true });
  if (!identity) stop(`ANDARU_FINGERPRINT needs openssl: ${problems.join()}`);
  const server = createServer(identity, (client) => {
    client.on('error', () => {});
    reach().then((socket) => {
      socket.on('close', () => client.destroy());
      client.on('close', () => socket.destroy());
      client.pipe(socket).pipe(client);
    }, (e) => {
      problems.push(`${host}:${port}: ${e.message}`);
      client.destroy();
    });
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  return server.address().port;
}

function stop(message) {
  console.error(message);
  process.exit(2);
}

const args = ['--ignore-certificate-errors'];
// An empty value is a pin that went missing on the way: relay refuses it. Every address leads to the relay, and a proxy
// would look them up itself. Playwright's headless shell does not know --no-proxy-server.
if (ANDARU_FINGERPRINT !== undefined) args.push(`--host-resolver-rules=MAP * 127.0.0.1:${await relay(ANDARU_FINGERPRINT)}`, '--proxy-server=direct://');
// Without a port, Chromium knows an IPv6 address only without its brackets.
else if (ANDARU_CONNECT) args.push(`--host-resolver-rules=MAP ${box.port ? box.host : bare(box.hostname)} ${ANDARU_CONNECT}`);
const browser = await chromium.launch({ executablePath: ANDARU_CHROMIUM || undefined, args });
const context = await browser.newContext({ viewport: desktop, ignoreHTTPSErrors: true });
await context.route('**/*', serve);
const page = await context.newPage();
page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`console ${m.type()}: ${m.text().slice(0, 300)}`); });
page.on('pageerror', (e) => problems.push(`pageerror: ${String(e).slice(0, 300)}`));
page.on('response', (r) => { if (r.status() >= 400) problems.push(`http ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`); });
// The requests a step waits for: all but the stream of events, which stays open. A request that a new page cut off
// (ERR_ABORTED) failed for no fault of the page.
const pending = new Set();
const live = (r) => r.resourceType() !== 'eventsource';
page.on('request', (r) => { if (live(r)) pending.add(r); });
page.on('requestfinished', (r) => pending.delete(r));
page.on('requestfailed', (r) => {
  pending.delete(r);
  if (live(r) && r.failure()?.errorText !== 'net::ERR_ABORTED') problems.push(`failed: ${r.method()} ${new URL(r.url()).pathname} ${r.failure()?.errorText ?? ''}`);
});

let count = 0;
let failed = false;
const path = () => { const u = new URL(page.url()); return u.pathname + u.search; };

// answers waits until the page's requests have their answers, so that a refused one fails this step and not a later
// one, and what is measured is the page with its data.
async function answers() {
  let note = '';
  const late = setTimeout(() => { note = `no answer to ${[...pending].map((r) => new URL(r.url()).pathname).join(', ')}`; pending.clear(); }, patience);
  while (pending.size) await new Promise((again) => setTimeout(again, 50));
  clearTimeout(late);
  return note;
}

// step waits for the address and the heading of where the walk should be now, runs the checks of the loaded page, and
// reports what went wrong on the way.
async function step(what, wantPath, wantHeading, checks) {
  count += 1;
  let note = '';
  try {
    await page.waitForURL((u) => u.pathname + u.search === wantPath, { timeout: patience });
    if (wantHeading) await page.getByRole('heading', { name: wantHeading, exact: true }).first().waitFor({ timeout: patience });
    await page.waitForFunction(() => document.readyState === 'complete', undefined, { timeout: patience });
    note = await answers();
    if (checks) await checks();
  } catch (e) {
    note = String(e).split('\n')[0].slice(0, 160);
  }
  await page.screenshot({ path: join(shots, `${String(count).padStart(2, '0')}.png`) });
  // The session's 401 is how the UI learns that nobody is signed in.
  const seen = problems.splice(0).filter((p) => p !== 'http 401 GET /api/v1/session' && !/^console error: Failed to load resource: the server responded with a status of 401 \(\w*\)$/.test(p));
  const ok = !note && !seen.length;
  if (!ok) failed = true;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${count}. ${what} -> ${path()} | title "${await page.title()}"${[note, ...seen].filter(Boolean).map((s) => ' | ' + s).join('')}`);
}

// menu opens item of the menu's group, and says whether the box has it: an add-on's pages are there only with it, and
// an item absent from a group is known only by not appearing.
async function menu(group, item) {
  const navigation = page.getByRole('navigation');
  const link = navigation.getByRole('link', { name: item, exact: true });
  if (!(await link.isVisible())) {
    // A group's name can carry a badge after it.
    const button = navigation.getByRole('button', { name: new RegExp(`^${group}\\b`) });
    if (await button.isVisible()) await button.click();
    if (!(await link.waitFor({ timeout: patience }).then(() => true, () => false))) {
      console.log(`skip menu: ${group} > ${item} (not on this box)`);
      return false;
    }
  }
  await link.click();
  return true;
}
// expect fails the next step when what the page shows is not as said.
function expect(holds, what) {
  if (!holds) problems.push(`expected: ${what}`);
}
// The least height of a control under a finger (styles.css, below 900px).
const finger = 44;

// phonePage checks a loaded page at a phone's width: nothing is wider than the page, and its first row of tabs, if it
// has one, is one line of tabs a finger can hit, that scrolls within its row, shows that it goes on, and brings the
// tab that is chosen into view.
async function phonePage(withTabs) {
  if (withTabs) {
    const row = page.getByRole('tablist').first();
    await row.waitFor({ timeout: patience });
    const all = row.getByRole('tab');
    const boxes = await all.evaluateAll((list) => list.map((tab) => { const { top, height } = tab.getBoundingClientRect(); return { top, height }; }));
    expect(boxes.every((box) => box.top === boxes[0].top), 'the tabs are on one line');
    expect(boxes.every((box) => box.height >= finger), `each tab is ${finger}px high or more`);
    const wider = await row.evaluate((r) => r.scrollWidth > r.clientWidth);
    if (!wider) console.log('     (the row of tabs fits: its scrolling is not checked)');
    const marked = (side) => row.and(page.locator(`[data-more-${side}]`)).waitFor({ timeout: patience }).then(() => true, () => false);
    if (wider) expect(await marked('after'), 'a row with more tabs than fit says so at its end');
    // The page's own click: the browser's driver would scroll the tab into view itself.
    await all.last().evaluate((tab) => tab.click());
    if (wider) expect(await marked('before'), 'the row scrolls to the last tab');
    expect(await all.last().evaluate((tab) => { const row = tab.closest('[role="tablist"]').getBoundingClientRect(); const { left, right } = tab.getBoundingClientRect(); return left >= row.left - 1 && right <= row.right + 1; }), 'the last tab is in view once chosen');
    await answers();
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), 'the page is no wider than the phone');
}

const signInButton = () => page.getByRole('button', { name: 'Sign in', exact: true }).waitFor({ timeout: patience });

try {
  // A deep link without a session shows the sign-in; after it, the page that was asked for.
  await page.goto(box.origin + '/firewall/aliases');
  await signInButton();
  await step('deep link /firewall/aliases with no session: sign-in page', '/firewall/aliases');
  await page.getByLabel('Login').fill(ANDARU_LOGIN);
  // Only the end of the line is not the password's: a password may start or end with a space.
  await page.getByLabel('Password').first().fill(readFileSync(ANDARU_PASSWORD_FILE, 'utf8').replace(/\r?\n$/, ''));
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await step('sign in: lands on the page asked for', '/firewall/aliases', 'Aliases');
  await page.getByRole('navigation').getByRole('link', { name: 'Dashboard', exact: true }).click();
  await step('menu: Dashboard', '/', 'Dashboard');
  await menu('Network', 'Interfaces');
  await step('menu: Network > Interfaces', '/network/interfaces', 'Interfaces');
  await menu('Firewall', 'Rules');
  await step('menu: Firewall > Rules', '/firewall/rules', 'Rules');
  if (await menu('pfBlockerNG', 'General')) await step('menu: pfBlockerNG > General', '/pfblockerng/general');
  const pfblockerng = await menu('pfBlockerNG', 'IP');
  if (pfblockerng) await step('menu: pfBlockerNG > IP', '/pfblockerng/ip');
  if (await menu('pfBlockerNG', 'Policies')) await step('menu: pfBlockerNG > Policies', '/pfblockerng/policies');
  if (await menu('pfBlockerNG', 'Users')) await step('menu: pfBlockerNG > Users', '/pfblockerng/users');
  const netplane = await menu('Network', 'Devices');
  if (netplane) await step('menu: Network > Devices (Netplane)', '/network/devices');
  if (await menu('Network', 'Topology')) await step('menu: Network > Topology (Netplane)', '/network/topology');
  await menu('System', 'Users');
  await page.locator('main h2:focus').waitFor({ timeout: patience }).catch(() => expect(false, 'a page opened from the menu has the focus on its heading'));
  await step('menu: System > Users, with the focus on the heading', '/system/users', 'Users');
  // The link past the menu is the first stop of the keyboard, and shows only with the focus.
  const skip = page.getByRole('link', { name: 'Skip to content', exact: true });
  const clipped = () => skip.evaluate((link) => getComputedStyle(link).clipPath !== 'none');
  expect(await clipped(), 'the link past the menu is out of sight without the focus');
  await skip.focus();
  expect(!(await clipped()), 'the link past the menu shows when it has the focus');
  await page.keyboard.press('Enter');
  expect(await page.evaluate(() => document.activeElement?.id === 'main'), 'the link past the menu takes the focus to the content');
  await step('link past the menu', '/system/users', 'Users');
  await menu('System', 'Backups');
  await step('menu: System > Backups', '/system/backups');
  await page.goBack();
  await step('back', '/system/users', 'Users');
  await page.goForward();
  await step('forward', '/system/backups');
  await page.goto(box.origin + '/vpn/wireguard');
  await step('deep link opened directly: /vpn/wireguard', '/vpn/wireguard', 'WireGuard');
  await page.reload();
  await step('reload on the deep page', '/vpn/wireguard', 'WireGuard');
  if (netplane) {
    await page.goto(box.origin + '/network/vlans/flow?vlan=10');
    await step('deep link with a query: /network/vlans/flow?vlan=10', '/network/vlans/flow?vlan=10');
  }
  await page.goto(box.origin + '/changes');
  await step('deep link opened directly: /changes', '/changes');
  if (await menu('pfBlockerNG', 'Feeds')) await step('menu: pfBlockerNG > Feeds', '/pfblockerng/feeds');
  if (await menu('Diagnostics', 'Tools & events')) await step('menu: Diagnostics > Tools & events (Netplane)', '/network/diagnostics');
  await page.setViewportSize(phone);
  await page.goto(box.origin + '/system/certificates');
  await step(`phone of ${phone.width}px: tabs of /system/certificates`, '/system/certificates', undefined, () => phonePage(true));
  if (pfblockerng) {
    await page.goto(box.origin + '/pfblockerng/ip');
    await step(`phone of ${phone.width}px: tabs of /pfblockerng/ip`, '/pfblockerng/ip', undefined, () => phonePage(true));
  }
  await page.goto(box.origin + '/');
  await step(`phone of ${phone.width}px: Dashboard`, '/', 'Dashboard', async () => {
    await phonePage(false);
    // The notice is there only while the box has saved changes that are not applied; the page of changes never shows it.
    const waiting = page.getByRole('status', { name: 'Saved changes are not applied yet', exact: true });
    if (!(await waiting.isVisible())) return console.log('     (no saved changes wait on the box: their notice is not checked)');
    expect(await waiting.getByRole('link').count() === 1, 'the notice of waiting changes has one button');
    expect((await waiting.boundingBox()).height < 2 * finger, 'the notice of waiting changes takes one line');
  });
  await page.setViewportSize(desktop);
  await page.goto(box.origin + '/no/such/page');
  await step('unknown path redirects to the dashboard', '/', 'Dashboard');
  await page.locator('main a[href="/system/details"]').first().click();
  await step('link in a dashboard card: Details', '/system/details');
  // Sign out, then the session is gone for back and for a deep link.
  await page.getByRole('banner').getByRole('button').last().click();
  await page.getByRole('menuitem', { name: 'Sign out' }).click();
  await signInButton();
  await step('account menu: Sign out shows the sign-in page', path());
  await page.goBack().catch(() => {});
  await signInButton();
  await step('back after sign-out still shows the sign-in page', path());
  await page.goto(box.origin + '/system/users');
  await signInButton();
  await step('deep link after sign-out: sign-in page', '/system/users');
} catch (e) {
  // What stops the walk outside a step: a control that is not there, a build that cannot be read.
  failed = true;
  console.log(`FAIL after step ${count} at ${path()}: ${[String(e).split('\n')[0].slice(0, 300), ...problems].join(' | ')}`);
  // A walk that stopped signed in leaves no session on the box.
  await page.evaluate(async () => {
    const session = await fetch('/api/v1/session');
    if (session.ok) await fetch('/api/v1/session', { method: 'DELETE', headers: { 'X-Andaru-CSRF': (await session.json()).csrfToken } });
  }).catch(() => {});
}

await browser.close();
console.log(`screenshots in ${shots}`);
process.exit(failed ? 1 : 0);
