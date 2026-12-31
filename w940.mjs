// andaru#940: "Add as list" on a group with a version of one's own of a feed, and the variant shown first. The feeds are put into the page's answers and writes are stopped; the box stays as it is.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);
await page.goto(origin + '/pfblockerng/feeds?family=ipv4'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const base = '/api/v1/config/pfblockerng/', cat = await api(page, 'GET', '/api/v1/pfblockerng/catalog');
const v = cat.ipv4.find((g) => g.name === 'PRI1').feeds[0].variants[0];
const several = (f) => !f.discontinued && f.variants.length > 1 && f.variants[0].id !== v.id;
const many = cat.ipv4.find((g) => !g.discontinued && g.feeds.some((f) => several(f))), multi = many.feeds.find(several), second = multi.variants[1];
const feeds = await api(page, 'GET', base + 'ipFeeds'), lists = await api(page, 'GET', base + 'ipLists');
const own = (id, name, of) => ({ version: '1', value: { id, name, family: 'ipv4', kind: 'download', state: 'enabled', update: { every: 'daily' }, source: 'https://example.com/list.txt', format: 'auto', catalogFeed: of.id } });
feeds.items = [own('own-1', 'my_version', v), own('own-3', 'my_other', v), own('own-2', 'my_second', second)]; lists.items = [];
await page.route('**' + base + 'ipFeeds*', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: feeds }) : r.abort())); await page.route('**' + base + 'ipLists*', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: lists }) : r.abort()));
await page.route('**/config/changes*', (r) => (r.request().method() === 'GET' ? r.fallback() : r.abort()));
for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 }); await page.goto(origin + '/pfblockerng/feeds?family=ipv4');
  const at = (name) => page.locator(`#pfb-group-ipv4-${name}`).locator('xpath=ancestor::section[1]'); await at('PRI1').waitFor({ timeout: 12000 });
  const shown = await at(many.name).getByRole('combobox', { name: `Feed of ${multi.provider}` }).first().evaluate((e) => e.selectedOptions[0].text);
  await at('PRI1').getByRole('button', { name: 'Add as list' }).click(); const d = page.getByRole('dialog'); await d.waitFor(); const n = d.getByRole('status', { name: 'Not saved yet' }); await n.waitFor(); await page.waitForTimeout(400);
  console.log(tag, width, JSON.stringify({ group: many.name, ownVersionOf: second.name, shown, original: v.name, listHasOwn: (await d.getByText('my_version').count()) > 0, notice: (await n.innerText()).replace(/\n+/g, ' | '), sideways: await page.evaluate(() => document.documentElement.scrollWidth > innerWidth) }));
  await page.screenshot({ path: `${shots}/940-${tag}-${width}.png` });
}
console.log('problems:', problems.join('; ').slice(0, 500) || 'none'); await browser.close();
