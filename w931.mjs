// andaru#931: changes whose answer is lost on the way: an action, a token, a password, a user and a device. The browser answers every change with 502, so nothing reaches the engine; an old version (412) on the DNS page is made the same way.
import { open, origin, signIn, api } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);
await page.goto(origin + '/'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
let status = 502;
await page.route(/\/api\/v1\//, (r) => (['GET', 'HEAD'].includes(r.request().method()) || /\/session$|preview$/.test(r.request().url()) ? r.fallback()
  : r.fulfill({ status, json: { error: status === 502 ? { code: 'BACKEND_UNAVAILABLE', message: 'The management API is temporarily unavailable.', details: [] } : { code: 'PRECONDITION_FAILED', message: 'The object changed.', details: [] } } })));
const only = process.argv[4];
const look = async (name, width, within = page) => {
  const a = within.getByRole('alert').filter({ hasNotText: 'Last update check' }).last(); await a.waitFor({ timeout: 12000 }); await page.waitForTimeout(300); await a.scrollIntoViewIfNeeded();
  const color = await a.evaluate((e) => getComputedStyle(e).backgroundColor);
  console.log(tag, width, name, JSON.stringify({ says: (await a.innerText()).replace(/\n+/g, ' | '), color, sideways: await page.evaluate(() => document.documentElement.scrollWidth > innerWidth) }));
  await page.screenshot({ path: `${shots}/931-${tag}-${name}-${width}.png` });
};
const step = async (name, f) => { if (only && only !== name) return; try { await f(); } catch (e) { console.log(tag, name, 'STOPPED', String(e).slice(0, 300)); await page.screenshot({ path: `${shots}/stopped-${tag}-${name}.png` }); } };
for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 }); const d = page.getByRole('dialog');
  await step('action', async () => { await page.goto(origin + '/system/updates'); await page.getByRole('button', { name: 'Check for updates' }).click({ timeout: 12000 }); await look('action', width); });
  await step('token', async () => { await page.goto(origin + '/system/tokens'); await page.getByRole('button', { name: 'Create token' }).click({ timeout: 12000 }); await d.getByLabel(/^Token name/).fill('automation'); await d.getByLabel('status.read', { exact: true }).check(); await d.getByRole('button', { name: 'Create token' }).click(); await look('token', width, d); });
  await step('password', async () => { await page.goto(origin + '/system/users'); await page.getByRole('button', { name: /password/i }).first().click({ timeout: 12000 });
    await d.locator('input[type=password]').nth(0).fill('old-password'); for (const n of [1, 2]) await d.locator('input[type=password]').nth(n).fill('violet-lemur-session-key-2026'); await d.getByRole('button', { name: 'Reset password' }).click(); await look('password', width, d); });
  await step('user', async () => { await page.goto(origin + '/system/users'); await page.getByRole('button', { name: 'Create user' }).click({ timeout: 12000 }); await d.getByLabel(/^Login/).fill('other'); await d.getByRole('button', { name: 'Create user' }).click(); await look('user', width, d); });
  await step('device', async () => { await page.goto(origin + '/network/devices'); await page.getByRole('button', { name: /^Add/ }).first().click({ timeout: 12000 }); await d.getByRole('textbox', { name: /^Name/ }).fill('Attic AP'); await d.getByRole('combobox').first().click(); await page.getByRole('option', { name: /OpenWrt/ }).click();
    await d.getByRole('textbox', { name: /address|URL/i }).first().fill('https://192.0.2.7'); await d.getByRole('textbox', { name: 'User name' }).fill('reader'); await d.locator('input[type=password]').first().fill('hunter3'); await d.getByRole('button', { name: 'Save' }).click(); await look('device', width, d); });
  await step('version', async () => { status = 412; await page.goto(origin + '/network/dns'); const dom = page.getByLabel(/Local domain/).first(); await dom.waitFor({ timeout: 12000 }); await dom.fill('office.test'); await page.getByRole('button', { name: 'Save', exact: true }).click(); await look('version', width); }); status = 502;
}
console.log('problems:', problems.filter((p) => !/502|412|401/.test(p)).join('; ').slice(0, 800) || 'none besides the made answers'); await browser.close();
