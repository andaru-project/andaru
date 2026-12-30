// Walks a built web UI in a real browser against a running engine: a deep link, sign-in, the menus, back and forward,
// a reload, redirects and sign-out. No CI job runs it; it is for a person or an agent that changed the UI.
//
// The browser opens the box's own address, as the engine accepts a sign-in only there, and gets the pages from the
// build on this machine (ANDARU_DIST) under the content security policy andaru-web gives them; only /api/ reaches the
// box. It signs in and out and reads: it saves nothing. The account's language must be English, and the box must have
// no upgrade question open, which would take the dashboard's place.
//
//   npm run build
//   npm install --no-save playwright-core@1.66.1 && npx playwright-core install chromium
//   ANDARU_URL=https://<box>:8443 ANDARU_PASSWORD_FILE=<file> node scripts/walk.mjs [--allow-changes] [directory for screenshots]
//
// The walk only reads. Besides the sign-in, the sign-out and the page's question about an upgrade, a request that
// could change the box (any method but GET and HEAD) is not sent, and fails the step that made it. --allow-changes sends them: only for a walk whose added
// steps are meant to change a box that may be changed.
//
// ANDARU_URL            the address the box's web interface answers at
// ANDARU_PASSWORD_FILE  a file outside the repository that holds the password
// ANDARU_LOGIN          the account; admin when absent
// ANDARU_CONNECT        host:port to connect to in place of ANDARU_URL's, for a box behind a tunnel
// ANDARU_DIST           the build to walk; web/dist when absent, and the box's own pages when empty
// ANDARU_CHROMIUM       the browser to run, when it is not the one playwright-core installs
//
// Each step waits for its address and heading, takes a screenshot, and fails on a console error or warning, a page
// error or an answer of 400 or more. The screenshots show the box: they go to a new directory for temporary files
// unless one is named, never into the repository. Copy the file to add the steps of the screen you changed.
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, normalize, resolve, sep } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const usage = `Usage: ANDARU_URL=https://<box>:8443 ANDARU_PASSWORD_FILE=<file> node scripts/walk.mjs [--allow-changes] [directory for screenshots]

Walks a build of the web UI in a browser against the box at ANDARU_URL. It only reads: besides the sign-in and the
sign-out, a request that could change the box is not sent, and fails its step.

  --allow-changes  send such requests; only when the walk's steps are meant to change a box that may be changed
  --help           show this

The top of the file lists the other settings.`;
const flags = process.argv.slice(2).filter((a) => a.startsWith('-'));
const [shotsArgument] = process.argv.slice(2).filter((a) => !a.startsWith('-'));
const { ANDARU_URL, ANDARU_PASSWORD_FILE, ANDARU_LOGIN = 'admin', ANDARU_CONNECT, ANDARU_CHROMIUM } = process.env;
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
// "" walks the box's own pages.
const dist = process.env.ANDARU_DIST === '' ? '' : resolve(process.env.ANDARU_DIST ?? fileURLToPath(new URL('../dist', import.meta.url)));
if (dist && !existsSync(join(dist, 'index.html'))) {
  console.error(`${dist} holds no build: npm run build`);
  process.exit(2);
}
const shots = shotsArgument ? resolve(shotsArgument) : mkdtempSync(join(tmpdir(), 'andaru-walk-'));
mkdirSync(shots, { recursive: true });
// A step that never ends fails after this long; it decides nothing else.
const patience = 15000;

// The policy of internal/web, whose index carries a nonce for its styles.
const csp = "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'";
const types = { '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.html': 'text/html', '.json': 'application/json', '.txt': 'text/plain' };

const problems = [];
// What the walk sends besides reads: the sign-in and the sign-out, and the question every page asks about an upgrade,
// a POST that the engine asks only the right to read for.
const sentAlways = ['/api/v1/session', '/api/v1/config/upgrade/preview'];

// serve answers every request but the API's from the build, as andaru-web does, and lets only reads, the sign-in and
// the sign-out through to the box unless changes are allowed.
async function serve(route) {
  const { pathname } = new URL(route.request().url());
  const method = route.request().method();
  if (pathname.startsWith('/api/') || !dist) {
    if (allowChanges || method === 'GET' || method === 'HEAD' || sentAlways.includes(pathname)) return route.continue();
    problems.push(`not sent, as the walk only reads: ${method} ${pathname}`);
    return route.abort();
  }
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

const args = ['--ignore-certificate-errors'];
if (ANDARU_CONNECT) args.push(`--host-resolver-rules=MAP ${box.host} ${ANDARU_CONNECT}`);
const browser = await chromium.launch({ executablePath: ANDARU_CHROMIUM || undefined, args });
const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true });
await context.route(`${box.origin}/**`, serve);
const page = await context.newPage();
page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(`console ${m.type()}: ${m.text().slice(0, 300)}`); });
page.on('pageerror', (e) => problems.push(`pageerror: ${String(e).slice(0, 300)}`));
page.on('response', (r) => { if (r.status() >= 400) problems.push(`http ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`); });

let count = 0;
let failed = false;
const path = () => { const u = new URL(page.url()); return u.pathname + u.search; };

// step waits for the address and the heading of where the walk should be now, and reports what went wrong on the way.
async function step(what, wantPath, wantHeading) {
  count += 1;
  let note = '';
  try {
    await page.waitForURL((u) => u.pathname + u.search === wantPath, { timeout: patience });
    if (wantHeading) await page.getByRole('heading', { name: wantHeading, exact: true }).first().waitFor({ timeout: patience });
    // For the screenshot only: a page that still loads is photographed as it is.
    await page.waitForLoadState('networkidle', { timeout: patience }).catch(() => {});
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
const signInButton = () => page.getByRole('button', { name: 'Sign in' }).waitFor({ timeout: patience });

try {
  // A deep link without a session shows the sign-in; after it, the page that was asked for.
  await page.goto(box.origin + '/firewall/aliases');
  await signInButton();
  await step('deep link /firewall/aliases with no session: sign-in page', '/firewall/aliases');
  await page.getByLabel('Login').fill(ANDARU_LOGIN);
  await page.getByLabel('Password').first().fill(readFileSync(ANDARU_PASSWORD_FILE, 'utf8').trim());
  await page.getByRole('button', { name: 'Sign in' }).click();
  await step('sign in: lands on the page asked for', '/firewall/aliases', 'Aliases');
  await page.getByRole('navigation').getByRole('link', { name: 'Dashboard', exact: true }).click();
  await step('menu: Dashboard', '/', 'Dashboard');
  await menu('Network', 'Interfaces');
  await step('menu: Network > Interfaces', '/network/interfaces', 'Interfaces');
  await menu('Firewall', 'Rules');
  await step('menu: Firewall > Rules', '/firewall/rules', 'Rules');
  if (await menu('pfBlockerNG', 'General')) await step('menu: pfBlockerNG > General', '/pfblockerng/general');
  if (await menu('pfBlockerNG', 'IP')) await step('menu: pfBlockerNG > IP', '/pfblockerng/ip');
  const netplane = await menu('Network', 'Devices');
  if (netplane) await step('menu: Network > Devices (Netplane)', '/network/devices');
  if (await menu('Network', 'Topology')) await step('menu: Network > Topology (Netplane)', '/network/topology');
  await menu('System', 'Users');
  await step('menu: System > Users', '/system/users', 'Users');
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
  console.log(`FAIL after step ${count} at ${path()}: ${String(e).split('\n')[0].slice(0, 300)}`);
}

await browser.close();
console.log(`screenshots in ${shots}`);
process.exit(failed ? 1 : 0);
