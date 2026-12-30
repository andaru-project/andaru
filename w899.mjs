// andaru#899: the DNS and DHCP pages with the settings of the box: badge, captions, and "Refresh" beside the description. Changes nothing.
import { open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open(); const [shots, tag] = process.argv.slice(2);
await page.goto(origin + '/network/dns'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
for (const path of ['dns', 'dhcp']) for (const width of [1280, 390]) {
  await page.setViewportSize({ width, height: 900 }); await page.goto(`${origin}/network/${path}`); await page.locator('main .mantine-Badge-root').first().waitFor(); await page.waitForTimeout(700);
  const seen = await page.evaluate(() => { const h = document.querySelector('main h2').closest('.mantine-Group-root').parentElement.getBoundingClientRect(), r = [...document.querySelectorAll('main button')].find((b) => /Refresh/.test(b.textContent))?.getBoundingClientRect(); return { badges: [...document.querySelectorAll('main .mantine-Badge-root')].map((b) => b.textContent), answers: [...document.querySelectorAll('main p')].map((p) => p.textContent).filter((t) => /DNS address/.test(t)), refreshBeside: r && r.top < h.bottom, sideways: document.documentElement.scrollWidth > innerWidth }; });
  console.log(tag, path, width, JSON.stringify(seen)); await page.screenshot({ path: `${shots}/899-${tag}-${path}-${width}.png` });
}
console.log('problems:', problems.join('; ') || 'none'); await browser.close();
