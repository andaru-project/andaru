// andaru#812: no button of a compact row breaks inside a word, at 320 and 360 px, with a script and credentials there (made here on the box when missing).
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page } = await open(); await page.goto(origin + '/pfblockerng/feeds'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
for (const [c, v] of [['credentials', { name: 'Walk_credentials', secrets: { api_key: { secret: 'pfb_credential_walk', set: 'walk', expectedVersion: '0' } } }], ['scripts', { name: 'ip_pre_walk.star', content: 'def transform(lines):\n    return lines\n' }]]) {
  const there = (await api(page, 'GET', `/api/v1/config/pfblockerng/${c}`)).items; if (!there.length) console.log(c, JSON.stringify(await api(page, 'POST', `/api/v1/config/pfblockerng/${c}`, v)).slice(0, 300));
}
let bad = false;
for (const width of [320, 360, 390]) for (const path of ['/pfblockerng/feeds?family=ipv4', '/pfblockerng/feeds?tab=credentials', '/pfblockerng/ip', '/pfblockerng/ip?family=ipv4']) {
  await page.setViewportSize({ width, height: 800 }); await page.goto(origin + path); await page.locator('.data-table.compact .row-actions button').first().waitFor(); await page.waitForTimeout(500);
  const seen = await page.evaluate(() => { const broken = [], n = {}; for (const l of document.querySelectorAll('.compact .row-actions .mantine-Button-label')) { n[l.textContent] = (n[l.textContent] ?? 0) + 1; const t = l.firstChild; for (const w of l.textContent.matchAll(/\S+/g)) { const r = document.createRange(); r.setStart(t, w.index); r.setEnd(t, w.index + w[0].length); if (new Set([...r.getClientRects()].map((x) => Math.round(x.top))).size > 1) broken.push(w[0]); } } return { n, broken, sideways: document.documentElement.scrollWidth > innerWidth || [...document.querySelectorAll('.data-table')].some((t) => t.scrollWidth > t.clientWidth + 1) }; });
  console.log(width, path, JSON.stringify(seen)); if (seen.broken.length || seen.sideways) bad = true;
}
await browser.close(); process.exit(bad ? 1 : 0);
