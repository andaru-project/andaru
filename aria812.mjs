import { open, origin, signIn } from './lib.mjs';
const { browser, page } = await open(); await page.setViewportSize({ width: 390, height: 800 });
await page.goto(origin + '/pfblockerng/feeds'); await page.getByRole('button', { name: 'Sign in' }).waitFor(); await signIn(page);
const cdp = await page.context().newCDPSession(page);
for (const [p, n] of [['/pfblockerng/feeds?family=ipv4', 0], ['/pfblockerng/ip?family=ipv4', 0]]) {
  await page.goto(origin + p); await page.locator('.data-table tbody tr').first().waitFor(); await page.waitForTimeout(600);
  const { nodes } = await cdp.send('Accessibility.getFullAXTree'); const texts = nodes.filter((x) => !x.ignored && ['StaticText', 'row', 'cell', 'table', 'button', 'switch'].includes(x.role?.value)).map((x) => `${x.role.value}:${x.name?.value ?? ''}`);
  console.log(nodes.filter((x) => /failed|own feed/i.test(x.name?.value ?? '')).slice(0, 4).map((x) => [x.role?.value, x.ignored, x.name.value].join(' '))); const i = texts.findIndex((x) => /^StaticText:(fails|Walk)$/.test(x)); console.log(p, texts.slice(Math.max(0, i - 6), i + 26).join(' | '));
}
await browser.close();
