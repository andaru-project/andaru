// Walks from a failure to its feed (andaru#811), on box.py's box after w810.mjs: the list Walk with the feeds works and fails.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open();
const shots = process.argv[2]; let bad = false;
async function step(what, run) {
  let failure = '';
  try { await run(); } catch (e) { failure = String(e).split('\n').slice(0, 3).join(' '); }
  const seen = problems.splice(0).filter((p) => !/401|409|503 GET \/api\/v1\/versions|status of 503/.test(p));
  if (failure || seen.length) bad = true;
  console.log(failure || seen.length ? 'FAIL' : 'ok  ', what, failure, seen.join(' ; '));
}
async function shot(name) {
  for (const width of [1280, 390]) { await page.setViewportSize({ width, height: 900 }); await page.waitForTimeout(400); await page.screenshot({ path: `${shots}/${name}-${width}.png` }); }
  await page.setViewportSize({ width: 1280, height: 900 });
}
const is = (ok, what) => { if (!ok) throw new Error(what); };
const focused = () => page.evaluate(() => document.activeElement?.id);
const visible = (id) => page.evaluate((id) => { const r = document.getElementById(id)?.getBoundingClientRect(); return r && r.top >= 0 && r.top < innerHeight; }, id);
await page.goto(origin + '/pfblockerng/update'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const feeds = (await api(page, 'GET', '/api/v1/config/pfblockerng/ipFeeds')).items;
const fails = feeds.find((f) => f.value.name === 'fails').value.id, anchor = `feed-${fails}`;
{
  const more = [['Office_allow', 'Addresses of the branch offices'], ['Partner_nets', 'Networks of partners'], ['zz_scanners', 'Hosts that scan us']];
  const operations = more.map(([name, description], i) => ({ op: 'create', collection: 'pfblockerng.ipFeeds', value: { id: `00000000-0000-4000-8000-0000000001${i}0`, name, description, family: 'ipv4', kind: 'download', state: 'enabled', update: { every: 'daily' }, format: 'auto', source: `http://192.168.1.253/${name}.txt` } })).filter((o) => !feeds.some((f) => f.value.name === o.value.name));
  if (operations.length) await api(page, 'POST', '/api/v1/config/changes', { operations });
}
await step('Update: the failure leads to the feed, by keyboard', async () => {
  const link = page.getByRole('link', { name: 'Feed fails (IPv4)' }); await link.waitFor({ timeout: 30_000 }); await shot('811-update'); await link.focus(); await page.keyboard.press('Enter');
  await page.locator(`#${anchor}`).waitFor(); await page.waitForTimeout(800);
  is(await focused() === anchor, `the focus is on ${await focused()}`); is(await visible(anchor), 'the feed is out of view');
  await shot('811-linked');
});
await step('the filter and Failed only, by keyboard', async () => {
  await page.getByRole('textbox', { name: 'Filter your feeds' }).focus(); await page.keyboard.type('scan');
  await page.getByText('Showing 1 of 5 feeds').waitFor(); await shot('811-filter');
  await page.keyboard.press('Control+A'); await page.keyboard.press('Delete'); await page.keyboard.press('Tab'); await page.keyboard.press('Space');
  await page.getByText('Showing 1 of 5 feeds').waitFor(); is(await page.locator(`#${anchor}`).count() === 1, 'the failed feed is not shown');
  await shot('811-failed-only');
  await page.getByRole('textbox', { name: 'Filter your feeds' }).fill('office'); await page.getByText('No failed IPv4 feed matches the filter.').waitFor(); await shot('811-no-match');
});
await step('IP: the state of the list leads to the feed', async () => {
  await page.getByRole('link', { name: 'IP', exact: true }).click(); const l = page.getByRole('link', { name: 'Feed fails' }); await l.waitFor(); await shot('811-ip'); await l.click();
  await page.locator(`#${anchor}`).waitFor(); await page.waitForTimeout(800); is(await focused() === anchor, `the focus is on ${await focused()}`);
});
await step('390 px: the failure leads to the feed', async () => {
  await page.setViewportSize({ width: 390, height: 800 }); await page.goto(origin + '/pfblockerng/update');
  const link = page.getByRole('link', { name: 'Feed fails (IPv4)' }); await link.waitFor(); const box = await link.boundingBox(); console.log('      link', JSON.stringify(box));
  await link.click(); await page.locator(`#${anchor}`).waitFor(); await page.waitForTimeout(800); is(await visible(anchor), 'the feed is out of view');
  await page.screenshot({ path: `${shots}/811-phone-landed.png` });
  is(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'the page scrolls sideways');
});
await step('a feed that is gone, by a link from Update', async () => {
  const lost = '00000000-0000-4000-8000-000000000999';
  // Not page.route with route.fetch: that leaves Chromium's address mapping, and would ask the real 192.168.1.1.
  await page.addInitScript(([from, to]) => {
    const real = window.fetch;
    window.fetch = async (...a) => { const r = await real(...a); return String(a[0]?.url ?? a[0]).endsWith('/pfblockerng/status') ? new Response((await r.text()).replaceAll(from, to), { status: r.status, headers: r.headers }) : r; };
  }, [fails, lost]);
  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: 900 }); await page.goto(origin + '/pfblockerng/update'); await page.getByRole('link', { name: 'Feed fails (IPv4)' }).click({ timeout: 10_000 });
    await page.getByText('The linked feed is no longer in your saved settings.').waitFor(); await page.waitForTimeout(800);
    is(await focused() === `feed-${lost}`, `the focus is on ${await focused()}`);
    const top = await page.evaluate((id) => document.getElementById(id).getBoundingClientRect().top, `feed-${lost}`); console.log('      top', width, top);
    await page.screenshot({ path: `${shots}/811-gone-${width}.png` }); is(top >= 56, 'the bar covers the notice');
  }
});
await step('the link opened on its own, as in a new tab, also with forced colours', async () => {
  for (const width of [390, 1280]) {
    await page.setViewportSize({ width, height: 500 }); await page.goto(origin + `/pfblockerng/feeds?family=ipv6#${anchor}`);
    await page.locator(`#${anchor}`).waitFor(); await page.waitForTimeout(1200);
    is(await focused() === anchor, `the focus is on ${await focused()}`); is(await visible(anchor), 'the feed is out of view');
    is(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'the page scrolls sideways');
    const [wide, border] = await page.evaluate((id) => { const r = document.getElementById(id), v = r.closest('.mantine-ScrollArea-viewport'); return [v.scrollWidth - v.clientWidth, getComputedStyle(r).borderLeftWidth]; }, anchor);
    console.log('      wider by', wide, 'border', border); is(wide <= 0, 'the table scrolls sideways');
    await page.screenshot({ path: `${shots}/811-direct-${width}.png` });
  }
  await page.emulateMedia({ forcedColors: 'active' }); await page.screenshot({ path: `${shots}/811-forced.png` }); await page.emulateMedia({ forcedColors: 'none' });
});
await step('deleting the linked feed reports nothing gone', async () => {
  await page.goto(origin + '/pfblockerng/feeds?family=ipv4#feed-00000000-0000-4000-8000-000000000120');
  await page.evaluate(() => { window.goneSeen = false; new MutationObserver(() => { if (document.body.innerText.includes('no longer in your saved')) window.goneSeen = true; }).observe(document.body, { childList: true, subtree: true, characterData: true }); });
  await page.getByRole('button', { name: 'Delete zz_scanners' }).click(); await page.getByRole('dialog').getByRole('button', { name: 'Delete feed' }).click();
  await page.locator('#feed-00000000-0000-4000-8000-000000000120').waitFor({ state: 'detached' }); await page.waitForTimeout(500);
  is(!await page.evaluate(() => window.goneSeen), 'the notice showed');
});
await browser.close(); process.exit(bad ? 1 : 0);
