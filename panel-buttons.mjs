// Opens the side panels of a built web UI in a real browser at a phone's width, scrolls each from top to end, and asks
// at every step who would take a tap on each button at the panel's foot. Fails when something else would (andaru#941).
//
// It needs no engine: panel-samples.json holds the answers, taken from the tests of the web UI on 2026-12-30.
//
//   cd web && npm run build && npx vite preview --port 6886 --strictPort &
//   npm install --no-save playwright-core@1.66.1 && npx playwright-core install chromium
//   HEIGHT=600 node panel-buttons.mjs http://127.0.0.1:6886
//
// WIDTH, HEIGHT  the window; 390 x 820 when absent. A low window finds more: a choice near the top passes the foot too.
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

const [url = 'http://127.0.0.1:6886'] = process.argv.slice(2);
const viewport = { width: Number(process.env.WIDTH ?? 390), height: Number(process.env.HEIGHT ?? 820) };
const samples = JSON.parse(readFileSync(new URL('panel-samples.json', import.meta.url), 'utf8'));
const queue = Object.keys(samples);
const found = [];
const failed = [];

// scan runs in the page: it unfolds what the open panel folds away, then taps at 21 points of each button.
function scan() {
  const panel = [...document.querySelectorAll('[role=dialog]')].filter((dialog) => dialog.querySelector('.drawer-actions')).at(-1);
  if (!panel) return null;
  panel.querySelectorAll('button[aria-expanded="false"]:not([aria-haspopup])').forEach((button) => button.click());
  return new Promise((done) => { setTimeout(() => {
    const foot = panel.querySelector('.drawer-actions');
    let scroller = foot;
    while (scroller && !(scroller.scrollHeight > scroller.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(scroller).overflowY))) scroller = scroller.parentElement;
    const end = scroller ? scroller.scrollHeight - scroller.clientHeight : 0;
    const takers = new Set();
    let points = 0;
    let covered = 0;
    for (let y = 0; ; y = Math.min(y + 9, end)) {
      if (scroller) scroller.scrollTop = y;
      for (const button of foot.querySelectorAll('button')) {
        const box = button.getBoundingClientRect();
        for (let i = 1; i < 8; i++) for (let k = 1; k < 4; k++) {
          const taker = document.elementFromPoint(box.x + (box.width * i) / 8, box.y + (box.height * k) / 4);
          points++;
          if (button.contains(taker)) continue;
          covered++;
          takers.add(taker?.textContent.slice(0, 30) || taker?.tagName);
        }
      }
      if (y >= end) break;
    }
    done({ title: panel.querySelector('h2')?.textContent, points, covered, takers: [...takers].slice(0, 4) });
  }, 250); });
}

const browser = await chromium.launch();
async function worker() {
  for (let path; (path = queue.shift());) {
    const context = await browser.newContext({ viewport, deviceScaleFactor: 2, locale: 'en-GB' });
    try {
      const page = await context.newPage();
      await page.route((to) => to.pathname.startsWith('/api/'), (route) => {
        const { pathname } = new URL(route.request().url());
        if (/\/(events|stream)$/.test(pathname)) return route.fulfill({ contentType: 'text/event-stream', body: 'retry: 600000\n\n' });
        const answer = samples[path][pathname];
        return answer === undefined ? route.fulfill({ status: 404, json: { error: { code: 'NOT_FOUND', message: `No sample for ${pathname}` } } }) : route.fulfill({ json: answer });
      });
      const visit = async () => { await page.goto(url + path); await page.locator('main button').first().waitFor(); await page.waitForTimeout(400); };
      await visit();
      const names = await page.evaluate(() => [...new Set([...document.querySelectorAll('main button')].filter((button) => button.offsetParent).map((button) => (button.getAttribute('aria-label') ?? button.textContent).trim()).filter((name) => /^(Add|New|Create|Edit)/.test(name)))]);
      let panels = 0;
      for (const name of names) {
        if (!await page.getByRole('button', { name, exact: true }).first().click({ timeout: 1500 }).then(() => true, () => false)) continue;
        await page.waitForTimeout(350);
        const result = await page.evaluate(scan);
        if (result) { panels++; found.push({ path, name, ...result }); }
        await visit();
      }
      if (panels === 0) failed.push(`${path}: no panel opened`);
    } catch (error) {
      failed.push(`${path}: ${error.message.split('\n')[0]}`);
    }
    await context.close();
  }
}
await Promise.all(Array.from({ length: 8 }, worker));
await browser.close();

for (const { path, name, title, points, covered, takers } of found.sort((a, b) => (a.path + a.name).localeCompare(b.path + b.name))) {
  console.log(`${covered ? 'COVERED' : 'ok     '} ${path} | ${title} | ${covered} of ${points}${covered ? ` | ${takers.join('; ')}` : ''}`);
}
for (const line of failed) console.log(`FAILED  ${line}`);
const bad = found.filter((panel) => panel.covered > 0).length;
console.log(`${found.length} panels at ${viewport.width} x ${viewport.height}, ${bad} with a covered button`);
process.exitCode = bad || failed.length || !found.length ? 1 : 0;
