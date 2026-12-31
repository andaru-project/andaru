// andaru#812, after #882: a known feed saved under another name and in no list, and one saved under its own name. Both are put into the page's answer; the box stays as it is.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);

await page.goto(origin + '/pfblockerng/feeds?family=ipv4'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
await page.goto(origin + '/pfblockerng/feeds?family=ipv4'); await page.locator('table[aria-label^="Feeds of"]').first().waitFor({ timeout: 12000 });
const all = JSON.stringify(await api(page, 'GET', '/api/v1/pfblockerng/catalog')), pick = (name) => { const m = all.match(new RegExp(`\\{[^{}]*"name":"${name}"[^{}]*\\}`)); return JSON.parse(m[0]); };
const one = pick('ISC_Block'), two = pick('CINS_army'); 
const j = await api(page, 'GET', '/api/v1/config/pfblockerng/ipFeeds'), like = j.items[0];
j.items.push(...[[one, 'office_blocks'], [two, two.name]].map(([v, name]) => ({ ...like, value: { ...like.value, id: v.id, name, source: v.source } })));
await page.route('**/api/v1/config/pfblockerng/ipFeeds*', (route) => route.fulfill({ json: j }));
for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 }); await page.goto(origin + '/pfblockerng/feeds?family=ipv4');
  const row = page.locator('table[aria-label^="Feeds of"] tr', { hasText: 'office_blocks' }).first(); await row.waitFor({ timeout: 12000 }); await page.waitForTimeout(600);
  const cell = (r) => r.locator('td[data-label="In lists"]').innerText();
  console.log(tag, width, JSON.stringify({ renamed: await cell(row), ownName: await cell(page.locator('table[aria-label^="Feeds of"] tr', { hasText: 'CINS_army' }).first()), sideways: await page.evaluate(() => document.documentElement.scrollWidth > innerWidth) }));
  await row.scrollIntoViewIfNeeded(); await row.evaluate((r) => scrollBy(0, r.getBoundingClientRect().top - 250)); await page.waitForTimeout(200); await page.screenshot({ path: `${shots}/${tag}-${width}.png` });
}
console.log('problems:', problems.join('; ') || 'none'); await browser.close();
