// andaru#849: a 401 for the session before must not end the new one. The page's fetch keeps the answer to the first read of the users
// until the walk lets it go as a 401, as the engine answers a request of a session that ended.
import { open, origin, signIn } from './lib.mjs';
const { browser, page } = await open(); const shots = process.argv[2];
await page.addInitScript(() => { const real = window.fetch; window.held = 0; window.fetch = (input, init) => { if (String(input).startsWith('/api/v1/users') && !init?.method?.match(/POST/) && !window.held++) return new Promise((resolve) => { window.release = () => resolve(new Response(JSON.stringify({ error: { code: 'AUTHENTICATION_REQUIRED', message: 'Sign in.', details: [] } }), { status: 401, headers: { 'Content-Type': 'application/json' } })); }); return real(input, init); }; });
await page.goto(origin + '/system/users'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
await page.waitForFunction(() => window.release, null, { timeout: 15000 });
await page.getByRole('button', { name: /^Account/ }).click(); await page.getByRole('menuitem', { name: 'Sign out' }).click(); await page.getByText('You signed out.').waitFor();
await signIn(page); await page.waitForTimeout(1500); await page.evaluate(() => window.release()); await page.waitForTimeout(1500);
const lost = await page.getByText('Your session expired').count(); console.log(process.env.PROXY_PORT, 'signed out by the late answer:', lost > 0);
if (shots) await page.screenshot({ path: `${shots}/849-${lost ? 'before' : 'after'}.png` });
await browser.close();
