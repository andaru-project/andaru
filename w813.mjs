// andaru#813: the pfBlockerNG widget, with a failed feed and two real unlocks, one of which ends while the page is open.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const shots = process.argv[2]; let bad = false;
const step = async (what, run) => {  if (bad) return; let why = ''; try { await run(); } catch (e) { why = String(e).split('\n').slice(0, 3).join(' '); bad = true; } console.log(why ? 'FAIL' : 'ok  ', what, why); };
const is = (ok, what) => { if (!ok) throw new Error(what); };
await page.goto(origin + '/'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const widget = page.getByRole('region', { name: 'pfBlockerNG' });
const shot = async (name) => { for (const width of [1280, 390]) { await page.setViewportSize({ width, height: 900 }); await page.waitForTimeout(500); await widget.evaluate((e) => e.scrollIntoView({ block: 'center' })); await page.waitForTimeout(200); await page.screenshot({ path: `${shots}/813-${name}-${width}.png` }); } await page.setViewportSize({ width: 1280, height: 900 }); };
await step('the state and the failed feed, no unlock', async () => { await widget.getByRole('link', { name: '1 feed failed' }).waitFor({ timeout: 20000 }); is(await widget.getByText('unlocked').count() === 0, 'mentions unlocks'); await shot('none'); });
await step('two unlocks show with their time', async () => {
  await api(page, 'POST', '/api/v1/pfblockerng/unlocks', { address: '192.0.2.1', duration: '1m' }); await api(page, 'POST', '/api/v1/pfblockerng/unlocks', { address: '198.51.100.7', duration: '5m' });
  await widget.getByRole('link', { name: '2 addresses are unlocked' }).waitFor({ timeout: 15000 }); console.log('     ', (await widget.innerText()).replace(/\n+/g, ' | ')); await shot('unlocked');
});
await step('the link opens the unlocks', async () => { await widget.getByRole('link', { name: '2 addresses are unlocked' }).click(); const h = page.getByRole('heading', { name: 'Temporary unlocks' }); await h.waitFor(); await page.waitForTimeout(800); is(await page.evaluate(() => document.activeElement?.id) === 'pfb-unlocks', 'the focus is not on the unlocks'); const y = (await h.boundingBox()).y; is(y > 0 && y < 900, `at ${y}`); await page.screenshot({ path: `${shots}/813-landed.png` }); await page.goBack(); });
await step('the one that ends leaves the widget', async () => { await widget.getByRole('link', { name: '1 address is unlocked' }).waitFor({ timeout: 80000 }); is(await widget.getByText('192.0.2.1').count() === 0, 'still there'); });
await step('blocked again', async () => { await api(page, 'DELETE', '/api/v1/pfblockerng/unlocks/198.51.100.7').catch((e) => console.log('     ', String(e).slice(0, 120))); });
await step('the failed feed link opens the failures', async () => { await widget.getByRole('link', { name: '1 feed failed' }).click(); await page.getByRole('heading', { name: 'Failures', exact: true }).waitFor(); await page.waitForTimeout(600); is(new URL(page.url()).pathname === '/pfblockerng/update', page.url()); });
console.log('problems:', problems.filter((p) => !/401/.test(p)).join(' ; ') || 'none'); await browser.close(); process.exit(bad ? 1 : 0);
