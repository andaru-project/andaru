// andaru#850: "Update now" reaches the engine, and its answer is lost: the page's fetch drops it.
import { open, origin, signIn } from './lib.mjs';
const { browser, page } = await open(); const [shots, tag] = process.argv.slice(2);
await page.addInitScript(() => { const real = window.fetch; window.fetch = async (input, init) => { const answer = await real(input, init); if (init?.method === 'POST' && String(input) === '/api/v1/pfblockerng/update') { window.answered = answer.status; throw new TypeError('connection reset'); } return answer; }; });
await page.goto(origin + '/pfblockerng/update'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const last = page.getByText(/^(Last Update|An Update runs)/); await last.waitFor(); console.log(tag, 'before:', await last.innerText());
await page.getByRole('button', { name: 'Update now' }).click(); await page.locator('[role=alert]').filter({ hasText: 'The Update' }).waitFor(); await page.waitForTimeout(2500);
console.log(tag, 'engine answered', await page.evaluate(() => window.answered)); console.log(tag, 'notice:', (await page.locator('[role=alert]').filter({ hasText: 'The Update' }).innerText()).replace(/\n/g, ' | ')); console.log(tag, 'after:', await last.innerText());
for (const width of [1280, 390]) { await page.setViewportSize({ width, height: 900 }); await page.waitForTimeout(400); await page.screenshot({ path: `${shots}/850-${tag}-${width}.png` }); }
await browser.close();
