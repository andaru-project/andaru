// IP in "Change order": label heights and cuts, taps over height, sideways scroll. Saves nothing.
import { open, origin, signIn } from './lib.mjs';
const { browser, page } = await open(); await page.setViewportSize({ width: 390, height: 800 });
await page.goto(origin + '/pfblockerng/ip?family=ipv4'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
await page.setViewportSize({ width: Number(process.env.WIDTH ?? 320), height: 800 });
await page.goto(origin + '/pfblockerng/ip?family=ipv4'); await page.getByRole('button', { name: 'Change order' }).click(); await page.waitForTimeout(500);
console.log(JSON.stringify(await page.evaluate(() => ({ labels: [...document.querySelectorAll('.data-table .mantine-Button-label')].map((e) => { const g = document.createRange(); g.selectNodeContents(e); return `${e.textContent}: ${g.getClientRects().length} line(s), cut ${e.scrollHeight > e.clientHeight || e.scrollWidth > e.clientWidth + 1}`; }), sideways: document.documentElement.scrollWidth > innerWidth }))));
await page.screenshot({ path: 'shots/812-order.png', fullPage: true }); await browser.close();
