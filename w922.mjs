// andaru#922: the DNS texts of the interface editor (DNS service enabled) and of the DHCPv6 editor without a DNS service. Changes nothing in the box; the answers are changed on their way to the page.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);
await page.goto(origin + '/'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const config = await api(page, 'GET', '/api/v1/config'); let dns = config.value.dns ?? { mode: 'recursive', segments: [config.value.segments[0].id], localDomain: 'home.arpa' };
const v6 = { mode: 'static', addresses: ['fd00:1::1/64'] };
const changed = (on) => ({ ...config, value: { ...config.value, dns: on ? dns : undefined, dhcp6: [], segments: config.value.segments.map((s) => (s.id === config.value.management.segment ? { ...s, addressing: { ...s.addressing, ipv6: v6 } } : s)) } });
let on = true; await page.route(/\/api\/v1\/config(\?|$)/, (r) => (r.request().method() === 'GET' ? r.fulfill({ json: changed(on) }) : r.abort()));
const wide = () => page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 });
  on = true; await page.goto(origin + '/network/interfaces'); await page.getByRole('button', { name: /^Edit / }).first().click({ timeout: 12000 });
  const d = page.getByRole('dialog'); const text = d.getByText(/Set the resolver mode, upstreams/); await text.waitFor({ timeout: 12000 }); await text.scrollIntoViewIfNeeded(); await page.waitForTimeout(300);
  console.log(tag, width, 'interface:', await text.innerText(), '| sideways', await wide()); await page.screenshot({ path: `${shots}/922-${tag}-interface-${width}.png` });
  on = false; await page.goto(origin + '/network/dhcp'); await page.getByRole('button', { name: /^Enable DHCPv6 on/ }).first().click({ timeout: 12000 });
  const s = page.getByRole('dialog').getByLabel('Search domains'); await s.waitFor(); await s.scrollIntoViewIfNeeded(); await page.waitForTimeout(300);
  console.log(tag, width, 'search:', await s.evaluate((e) => document.getElementById(e.getAttribute('aria-describedby').split(' ')[0]).textContent), '| sideways', await wide()); await page.screenshot({ path: `${shots}/922-${tag}-search-${width}.png` });
}
console.log('problems:', problems.filter((p) => !/401/.test(p)).join('; ').slice(0, 400) || 'none'); await browser.close();
