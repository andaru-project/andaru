// andaru#917: the dashboard's card, the DNS page after a failed first read, "DHCP default", and the DHCPv6 editor. Changes nothing in the box.
import { open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);
await page.goto(origin + '/'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const shot = (n, w) => page.screenshot({ path: `${shots}/917-${tag}-${n}-${w}.png` }), wide = () => page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 });
  await page.goto(origin + '/'); const card = page.getByRole('region', { name: 'Getting started' }); await card.waitFor({ timeout: 12000 });
  console.log(tag, width, 'card', JSON.stringify((await card.locator('li').allInnerTexts()).filter((x) => /DHCP server|DNS resolver/.test(x))), 'sideways', await wide());
  await card.scrollIntoViewIfNeeded(); await shot('card', width);
  await page.goto(origin + '/network/dns'); const tick = page.getByRole('checkbox', { name: /Management LAN/ }); await tick.waitFor({ timeout: 12000 });
  const marks = () => page.getByText('DHCP default').count(), before = await marks(); await tick.uncheck(); const after = await marks();
  console.log(tag, width, 'DHCP default ticked', before, 'unticked', after, '| help:', await page.getByText(/leases under the local domain|static leases under/).innerText()); await shot('untick', width);
  await page.route('**/api/v1/config/dns', (r) => r.fulfill({ status: 503, json: { error: { code: 'UNAVAILABLE', message: 'The saved settings cannot be read now.', details: [] } } }));
  await page.goto(origin + '/network/dns'); await page.getByText('DNS request failed').waitFor({ timeout: 12000 }); await shot('failed', width);
  const again = page.getByRole('button', { name: 'Reload' }), has = await again.count(); await page.unroute('**/api/v1/config/dns');
  if (has) { await again.click(); await tick.waitFor({ timeout: 12000 }); }
  console.log(tag, width, 'reload button', has, 'page back', has ? await tick.count() : 0);
}
console.log('problems:', problems.join('; ').slice(0, 600) || 'none'); await browser.close();
