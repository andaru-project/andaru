// andaru#921: a save whose answer is lost on the way, in a side panel (zone) and on a page (DNS). The browser answers the save with 502, so nothing reaches the engine.
import { open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);
await page.goto(origin + '/'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
await page.route(/\/config\/(zones|dns)(\?|$)/, (r) => (r.request().method() === 'GET' ? r.fallback() : r.fulfill({ status: 502, json: { error: { code: 'BACKEND_UNAVAILABLE', message: 'The management API is temporarily unavailable.', details: [] } } })));
const look = async (name, width) => {
  const a = page.getByRole('alert').filter({ hasText: /was not saved|may have been saved/ }).first(); await a.waitFor({ timeout: 12000 }); await page.waitForTimeout(300);
  const [color, box] = await a.evaluate((e) => [getComputedStyle(e).backgroundColor, e.getBoundingClientRect()].map((x) => (typeof x === 'string' ? x : { top: Math.round(x.top), bottom: Math.round(x.bottom), right: Math.round(x.right) })));
  console.log(tag, width, name, JSON.stringify({ says: (await a.innerText()).replace(/\n+/g, ' | '), color, box, sideways: await page.evaluate(() => document.documentElement.scrollWidth > innerWidth) }));
  await page.screenshot({ path: `${shots}/921-${tag}-${name}-${width}.png` });
};
for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 });
  await page.goto(origin + '/firewall/zones'); await page.getByRole('button', { name: 'Add zone' }).first().click({ timeout: 12000 }); const d = page.getByRole('dialog'); await d.waitFor();
  await d.getByRole('textbox', { name: /^Name/ }).first().fill('office'); await d.locator('button[type=submit]').click(); await look('panel', width);
  await page.goto(origin + '/network/dns'); const dom = page.getByLabel(/Local domain/).first(); await dom.waitFor({ timeout: 12000 }); await dom.fill('office.test'); await page.getByRole('button', { name: 'Save', exact: true }).click(); await look('page', width);
  console.log(tag, width, 'typed value kept', await dom.inputValue());
}
console.log('problems:', problems.filter((p) => !/502|401/.test(p)).join('; ').slice(0, 500) || 'none besides the made 502s'); await browser.close();
