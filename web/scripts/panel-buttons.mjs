// Opens side panels of the built web UI in Chrome at a phone's width, scrolls each from top to end, and fails when
// something else than a button at the panel's foot would take a tap on it (#941). Run `npm run build` first.
// ANDARU_CHROMIUM names another browser than the installed Chrome.
import { chromium } from 'playwright-core';
import { preview } from 'vite';

const panels = {
  '/firewall/aliases': 'Add address alias', '/firewall/nat': 'Add port forward', '/firewall/rules': 'Add rule', '/firewall/schedules': 'Add schedule', '/firewall/zones': 'Add zone',
  '/network/virtual-ips': 'Add virtual IP', '/pfblockerng/ip': 'Add IPv4 group', '/pfblockerng/policies': 'Add policy', '/pfblockerng/users': 'Add user', '/vpn/ipsec': 'Add connection', '/vpn/openvpn': 'Add instance', '/vpn/wireguard': 'Add interface',
};
// Every request gets this one answer: an administrator's session, and a box with nothing on it but two zones and a user group.
const answer = {
  account: { id: 'usr_a', login: 'admin', displayName: 'Administrator' }, csrfToken: 'csrf', expiresAt: '2099-01-01T00:00:00Z', idleTimeoutSeconds: 1800,
  capabilities: ['status.read', 'configuration.read', 'configuration.write', 'secrets.write', 'vpn.read'],
  state: 'saved', savedVersion: '1', version: '1', items: [], questions: [], notices: [], pointers: {},
  value: { links: [], segments: [], zones: [{ id: 'zon_wan', name: 'WAN' }, { id: 'zon_lan', name: 'LAN' }], pfblockerng: { userGroups: [{ id: 'pug_a', name: 'Children' }] } },
};

// scan runs in the page and returns what would take a tap in place of a button at the foot.
function scan(foot) {
  let scroller = foot;
  while (scroller && !(scroller.scrollHeight > scroller.clientHeight + 1 && /auto|scroll/.test(getComputedStyle(scroller).overflowY))) scroller = scroller.parentElement;
  const takers = new Set();
  for (let top = 0; top === 0 || top < scroller?.scrollHeight - scroller?.clientHeight + 9; top += 9) {
    if (scroller) scroller.scrollTop = top;
    for (const button of foot.querySelectorAll('button')) {
      const box = button.getBoundingClientRect();
      for (const x of [0.1, 0.3, 0.5, 0.7, 0.9]) {
        for (const y of [0.2, 0.5, 0.8]) {
          const taker = document.elementFromPoint(box.x + box.width * x, box.y + box.height * y);
          if (!button.contains(taker)) takers.add(taker?.textContent.slice(0, 30) || 'something without text');
        }
      }
    }
  }
  return [...takers];
}

const server = await preview({ logLevel: 'error', preview: { host: '127.0.0.1', port: 0 } });
const browser = await chromium.launch(process.env.ANDARU_CHROMIUM ? { executablePath: process.env.ANDARU_CHROMIUM } : { channel: 'chrome' });
for (const [path, name] of Object.entries(panels)) {
  const page = await browser.newPage({ viewport: { width: 390, height: 600 }, locale: 'en-GB', reducedMotion: 'reduce' });
  await page.route('**/api/**', (route) => route.fulfill({ json: answer }));
  await page.goto(new URL(path, server.resolvedUrls.local[0]).href);
  await page.locator('main').getByRole('button', { name, exact: true }).first().click();
  const takers = await page.locator('[role=dialog] .drawer-actions').evaluate(scan);
  console.log(`${path}, ${name}: ${takers.length ? `the buttons are covered by ${takers.join('; ')}` : 'ok'}`);
  if (takers.length) process.exitCode = 1;
  await page.close();
}
await browser.close();
await server.close();
