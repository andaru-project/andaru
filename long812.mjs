// andaru#812: at 320 px, a catalog row whose Edit button names an own version with a long name, and two failed feeds with short reasons, put into the real page.
import { open, origin, signIn } from './lib.mjs';
const { browser, page } = await open(); await page.setViewportSize({ width: 320, height: 800 });
await page.goto(origin + '/pfblockerng/feeds?family=ipv4'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
await page.locator('table[aria-label="Feeds of PRI1"] tbody tr').first().waitFor();
console.log('catalog', await page.evaluate(() => { const r = [...document.querySelectorAll('table[aria-label="Feeds of PRI1"] tbody tr')].find((r) => r.querySelector('.row-actions')); r.querySelector('.row-actions .mantine-Button-label').textContent = 'Edit My_own_version_of_this_feed_with_a_long_name'; const w = (e) => Math.round(e.getBoundingClientRect().width); return { first: w(r.cells[0]), actions: w(r.querySelector('.row-actions')), row: w(r), sideways: document.documentElement.scrollWidth > innerWidth }; }));
await page.setViewportSize({ width: 390, height: 800 });
await page.goto(origin + '/pfblockerng/ip?family=ipv4'); await page.locator('.data-table tbody tr .mantine-Anchor-root').first().waitFor();
console.log('failures', await page.evaluate(() => { const a = document.querySelector('.data-table tbody tr .mantine-Anchor-root'), s = a.closest('.mantine-Stack-root'), outer = s.parentElement; a.textContent = 'A'; a.nextElementSibling?.remove(); s.lastElementChild.textContent = 'No reason.'; const b = s.cloneNode(true); outer.append(b); while (outer.firstElementChild !== s) outer.firstElementChild.remove();
  const edit = [...s.closest('tr').querySelectorAll('.row-actions button')]; s.scrollIntoView({ block: 'center' });
  const lost = (e) => { const r = e.getBoundingClientRect(); let n = 0; for (let y = r.top + .5; y < r.bottom; y++) for (const x of [r.left + 2, r.left + r.width / 2, r.right - 2]) { const at = document.elementFromPoint(x, y); if (at !== e && !e.contains(at)) { n++; break; } } return `${n}/${Math.round(r.height)}`; };
  return { links: [a, b.querySelector('a')].map(lost), buttons: edit.map(lost) }; }));
await browser.close();
