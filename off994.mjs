// The Updates page while no list is in effect, and the refusal of an Update. The engine's answers for the two states are given here.
import { open, origin, signIn } from './lib.mjs';
const name = process.argv[2];
const { browser, page, problems } = await open();
const status = '**/api/v1/pfblockerng/status';
const real = { status: 0 };
page.on('response', async (r) => { if (r.url().endsWith('/pfblockerng/status')) real.status = r.status(); });
await page.goto(origin + '/pfblockerng/update'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
await page.goto(origin + '/pfblockerng/update');
await page.getByRole('button', { name: 'Update now' }).waitFor();
const update = '**/api/v1/pfblockerng/update';
await page.route(update, (r) => r.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: { code: 'PFBLOCKERNG_OFF', key: 'api.pfblockerng.off', message: 'off' } }) }));
await page.getByRole('button', { name: 'Update now' }).click();
await page.getByText(/is not running:|is in effect\. /).waitFor();
for (const width of [1280, 390, 320]) { await page.setViewportSize({ width, height: 900 }); await page.waitForTimeout(500); await page.screenshot({ path: `${process.argv[3]}/${name}-refused-${width}.png` }); console.log('refused', width, 'overflow', await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)); }
await page.route(status, (r) => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ updating: false, waiting: false, applyPending: false, nextUpdate: null, nextScheduled: null, lists: [], feeds: [], enabled: false, core: false, outpost: false, failures: [], update: null }) }));
await page.reload();
const link = page.getByRole('link', { name: /Open the IP lists|Add or enable a list/ }); await link.waitFor();
for (const width of [1280, 390, 320]) { await page.setViewportSize({ width, height: 900 }); await page.waitForTimeout(500); await page.screenshot({ path: `${process.argv[3]}/${name}-off-${width}.png` }); console.log('off', width, 'overflow', await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)); }
console.log(await page.getByRole('status').filter({ has: link }).innerText());
await link.click(); await page.waitForURL('**/pfblockerng/ip'); console.log('link opens', new URL(page.url()).pathname, await page.getByRole('heading', { level: 2 }).first().innerText());
console.log(problems.length ? problems : 'no console errors'); await browser.close();
