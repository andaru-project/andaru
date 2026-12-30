// The browser and the engine's API for a walk of box.py's box. The engine takes requests only under its own name, so the
// browser is told that the box's address is the proxy (proxy.mjs) on this machine.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT ?? 'playwright-core');
export const origin = 'https://192.168.1.1:8443';
const password = readFileSync(process.env.BOX_PASSWORD, 'utf8').trim();
export async function open() {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, args: [`--host-resolver-rules=MAP 192.168.1.1:8443 127.0.0.1:${process.env.PROXY_PORT ?? 28443}`, '--ignore-certificate-errors', '--no-sandbox'] });
  const page = await (await browser.newContext({ viewport: { width: 1280, height: 900 }, ignoreHTTPSErrors: true })).newPage();
  const problems = [];
  page.on('console', (m) => { if (['error', 'warning'].includes(m.type())) problems.push(`console ${m.type()}: ${m.text().slice(0, 300)}`); });
  page.on('pageerror', (e) => problems.push(`pageerror: ${String(e).slice(0, 300)}`));
  page.on('response', async (r) => { if (r.status() >= 400) problems.push(`http ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname} ${(await r.text().catch(() => '')).slice(0, 200)}`); });
  return { browser, page, problems };
}
export async function signIn(page) {
  await page.getByLabel('Login').fill('admin');
  await page.getByLabel('Password', { exact: false }).first().fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('heading', { level: 2 }).first().waitFor();
}
// api calls the engine in a session of its own, as a read of the session replaces the token that the page holds.
let own;
export async function api(page, method, path, body, headers) {
  own ??= (async () => {
    const other = await (await page.context().browser().newContext({ ignoreHTTPSErrors: true })).newPage();
    await other.goto(origin); await signIn(other); await other.waitForTimeout(3000); await other.goto(origin + '/api/v1/session');
    return { other, token: JSON.parse(await other.locator('body').innerText()).csrfToken };
  })();
  const { other, token } = await own;
  return other.evaluate(async ([method, path, body, headers, token]) => {
    const r = await fetch(path, { method, headers: { 'Content-Type': 'application/json', 'X-Andaru-CSRF': token, 'Idempotency-Key': crypto.randomUUID(), ...headers }, body: body && JSON.stringify(body) });
    const text = await r.text();
    if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text}`);
    return text && JSON.parse(text);
  }, [method, path, body, headers, token]);
}
