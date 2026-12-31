// andaru#918: a list made from the group PRI1 whose feed was replaced by a version of one's own. The feed and the list are put into the page's answers; the box stays as it is.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);
await page.goto(origin + '/pfblockerng/feeds?family=ipv4'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const base = '/api/v1/config/pfblockerng/', cat = await api(page, 'GET', '/api/v1/pfblockerng/catalog'), group = cat.ipv4.find((g) => g.name === 'PRI1'), v = group.feeds[0].variants[0];
const feeds = await api(page, 'GET', base + 'ipFeeds'), lists = await api(page, 'GET', base + 'ipLists');
feeds.items.push({ version: '1', value: { id: 'own-version', name: 'my_version', family: 'ipv4', kind: 'download', state: 'enabled', update: { every: 'daily' }, source: v.source ?? 'https://example.com/list.txt', format: 'auto', catalogFeed: v.id } });
lists.items = [...lists.items.filter((l) => l.value.name !== 'PRI1'), { version: '1', value: { id: 'ipl_walk', name: 'PRI1', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, entries: [{ kind: 'feed', ref: 'own-version', enabled: true }] } }];
await page.route('**' + base + 'ipFeeds*', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: feeds }) : r.abort())); await page.route('**' + base + 'ipLists*', (r) => (r.request().method() === 'GET' ? r.fulfill({ json: lists }) : r.abort()));
for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 }); await page.goto(origin + '/pfblockerng/feeds?family=ipv4');
  const g = page.locator('#pfb-group-ipv4-PRI1').locator('xpath=ancestor::section[1]'); await g.waitFor({ timeout: 12000 });
  const head = { open: await g.getByRole('button', { name: 'Open list PRI1' }).count(), add: await g.getByRole('button', { name: 'Add as list' }).count() };
  await g.evaluate((e) => scrollBy(0, e.getBoundingClientRect().top - 90)); await page.waitForTimeout(200); await page.screenshot({ path: `${shots}/918-${tag}-${width}.png` });
  await g.getByRole('button', { name: head.add ? 'Add as list' : 'Open list PRI1' }).first().click(); const d = page.getByRole('dialog'); await d.waitFor();
  console.log(tag, width, JSON.stringify({ ...head, opens: await d.getByRole('heading').first().innerText(), name: await d.getByRole('textbox', { name: /^Name/ }).first().inputValue(), sideways: await page.evaluate(() => document.documentElement.scrollWidth > innerWidth) }));
}
console.log('problems:', problems.join('; ').slice(0, 500) || 'none'); await browser.close();
