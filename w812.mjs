// Measures the rows of the pfBlockerNG tables at 390 x 800 (andaru#812): height of each row, controls under 44 px, sideways scroll.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page } = await open(); const [shots, tag] = process.argv.slice(2); let bad = false;
await page.setViewportSize({ width: 390, height: 800 });
await page.goto(origin + '/pfblockerng/feeds'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
// A list with the longest name, off, with both feeds: saved, not applied.
const feeds = (await api(page, 'GET', '/api/v1/config/pfblockerng/ipFeeds')).items, lists = (await api(page, 'GET', '/api/v1/config/pfblockerng/ipLists')).items, long = 'Office_and_Partner_nets1';
if (process.argv[4] && !lists.some((l) => l.value.name === long)) await api(page, 'POST', '/api/v1/config/changes', { operations: [{ op: 'create', collection: 'pfblockerng.ipLists', value: { name: long, enabled: false, family: 'ipv4', action: 'deny', inbound: {}, entries: feeds.filter((f) => ['works', 'fails'].includes(f.value.name)).map((f) => ({ kind: 'feed', ref: f.value.id, enabled: true })) } }] });
const width = Number(process.env.WIDTH ?? 390); await page.setViewportSize({ width, height: 800 });
for (const [name, path, ready] of [['feeds', '/pfblockerng/feeds?family=ipv4', 'Your feeds'], ['credentials', '/pfblockerng/feeds?tab=credentials', null], ['ip', '/pfblockerng/ip?family=ipv4', null], ['update', '/pfblockerng/update', 'Failures']]) {
  await page.goto(origin + path); await page.locator('.data-table tbody tr').first().waitFor({ timeout: 20_000 }); await page.waitForTimeout(700);
  const seen = await page.evaluate(() => ({
    tables: [...document.querySelectorAll('.data-table')].map((t) => { const h = [...t.querySelectorAll('tbody tr')].map((r) => Math.round(r.getBoundingClientRect().height)); return `${t.getAttribute('aria-label')}: ${h.length} rows, mean ${Math.round(h.reduce((a, b) => a + b, 0) / h.length)} [${h.slice(0, 8)}]`; }).slice(0, 4),
    all: (() => { const h = [...document.querySelectorAll('.data-table tbody tr')].map((r) => r.getBoundingClientRect().height); return `${h.length} rows, mean ${Math.round(h.reduce((a, b) => a + b, 0) / h.length)}`; })(),
    small: [...document.querySelectorAll('.data-table :is(button, a, select, input, summary)')].filter((e) => !e.closest('p')).map((e) => [e.textContent.slice(0, 20) || e.getAttribute('aria-label'), Math.round((e.closest('.mantine-Switch-root') ?? e).getBoundingClientRect().height)]).filter(([, h]) => h < 44 && h > 0).slice(0, 6),
    covered: (() => { const bad = []; for (const e of document.querySelectorAll('.data-table :is(a, button, select)')) { if (e.closest('p')) continue; e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); if (r.height < 1) continue; let hit = 0, all = 0; for (let y = r.top + 1; y < r.bottom; y += 2) { all++; const at = document.elementFromPoint(r.left + r.width / 2, y); if (at === e || e.contains(at)) hit++; } if (hit < all) bad.push(`${(e.textContent || e.getAttribute('aria-label')).slice(0, 30)} ${hit * 2}/${all * 2}`); } scrollTo(0, 0); return `${bad.length} covered: ${bad.slice(0, 6).join('; ')}`; })(),
    cut: [...document.querySelectorAll('.data-table .mantine-Button-label')].filter((e) => e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight).map((e) => e.textContent).slice(0, 6),
    sideways: document.documentElement.scrollWidth > innerWidth || [...document.querySelectorAll('.data-table')].some((t) => t.scrollWidth > t.clientWidth + 1 || t.getBoundingClientRect().right > innerWidth),
  }));
  console.log(name, JSON.stringify(seen, null, 1)); if (seen.sideways) bad = true;
  await page.locator('.data-table').first().evaluate((t) => { t.scrollIntoView(); }); await page.waitForTimeout(200); await page.screenshot({ path: `${shots}/812-${tag}-${name}${width === 390 ? '' : '-' + width}.png` });
}
await browser.close(); process.exit(bad ? 1 : 0);
