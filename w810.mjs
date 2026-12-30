// Walks the Update page of pfBlockerNG (andaru#810) on box.py's box: a list with one feed that works and one that fails.
import { api, open, origin, signIn } from './lib.mjs';
const { browser, page, problems } = await open();
const shots = process.argv[2]; let bad = false;
async function step(what, run) {
  let failure = '';
  try { await run(); } catch (e) { failure = String(e).split('\n').slice(0, 3).join(' '); }
  const seen = problems.splice(0).filter((p) => !/401|409|503 GET \/api\/v1\/versions|status of 503/.test(p));
  if (failure || seen.length) bad = true;
  console.log(failure || seen.length ? 'FAIL' : 'ok  ', what, failure, seen.join(' ; '));
}
async function shot(name) {
  for (const width of [1280, 390]) { await page.setViewportSize({ width, height: 900 }); await page.waitForTimeout(400); await page.screenshot({ path: `${shots}/${name}-${width}.png`, fullPage: true }); }
  await page.setViewportSize({ width: 1280, height: 900 });
}
const heading = (name) => page.getByRole('heading', { level: 3, name });
const sees = (text, timeout = 20_000) => page.getByText(text).first().waitFor({ timeout });
const status = () => api(page, 'GET', '/api/v1/pfblockerng/status');
async function applied(operations) {
  const { savedVersion } = await api(page, 'POST', '/api/v1/config/changes', { operations });
  const apply = await api(page, 'POST', '/api/v1/applies', { savedVersion, confirmTimeoutSeconds: 300 });
  return () => api(page, 'POST', `/api/v1/applies/${apply.id}/confirmation`);
}
async function ended(before) {
  for (let i = 0; i < 90; i++) { const s = await status(); if (!s.updating && s.update && s.update.startedAt !== before) return s; await page.waitForTimeout(1000); }
  throw new Error('no Update ended within 90 s: ' + JSON.stringify(await status()));
}
const feed = (id, name, path) => ({ op: 'create', collection: 'pfblockerng.ipFeeds', value: { id, name, family: 'ipv4', kind: 'download', state: 'enabled', update: { every: 'daily' }, format: 'auto', source: `http://192.168.1.253/${path}` } });
const settings = async (scheduledUpdates) => {
  const path = '/api/v1/config/pfblockerng/ipSettings';
  const { version } = await api(page, 'GET', path);
  return api(page, 'PUT', path, { place: 'listsFirst', scheduledUpdates, updateAt: { weekday: 7, hour: 0, minute: 0 }, checkText: false, blockPrivateHosts: true, allowedHosts: ['192.168.1.253'], reservedFilter: false }, { 'If-Match': `"pfblockerng.ipSettings.${version}"` });
};

await page.goto(origin + '/pfblockerng/update');
await page.getByRole('button', { name: 'Sign in' }).waitFor();
await signIn(page);
if (process.argv[3] === 'try') { console.log(JSON.stringify(await status())); console.log(JSON.stringify(await api(page, 'GET', '/api/v1/config/pfblockerng/ipSettings'))); await browser.close(); process.exit(0); }

const feeds = { works: '00000000-0000-4000-8000-000000000001', fails: '00000000-0000-4000-8000-000000000002' };
const update = async (name) => { const before = (await status()).update?.startedAt; await page.waitForTimeout(1100); await page.getByRole('button', { name }).click(); await sees('Update requested'); return ended(before); };
let confirm;

await step('without a list: not running, and no buttons', async () => {
  await sees('pfBlockerNG is not running'); await sees('Add or enable a list.');
  if (await page.getByRole('button', { name: 'Update now' }).count()) throw new Error('Update now is offered');
  await shot('1-off');
});
await step('an apply waits for its confirmation: no Update until then', async () => {
  await settings(true);
  confirm = await applied([feed(feeds.works, 'works', 'works.txt'), feed(feeds.fails, 'fails', 'fails.txt'),
    { op: 'create', collection: 'pfblockerng.ipLists', value: { name: 'Walk', enabled: true, family: 'ipv4', action: 'deny', inbound: {}, outbound: {}, entries: Object.values(feeds).map((ref) => ({ kind: 'feed', ref, enabled: true })) } }]);
  await sees('You can start an Update after the apply is confirmed or rolled back.', 30_000);
  if (await page.getByRole('button', { name: 'Update now' }).isEnabled()) throw new Error('Update now is enabled');
  await shot('2-apply-waits');
});
await step('confirmed: a change waits for the next Update', async () => { await confirm(); await heading('A change waits for the next Update.').waitFor({ timeout: 40_000 }); await sees('The lists do not use the applied settings yet.', 40_000); await shot('3-change-waits'); });
await step('Update now: ends with failures, one feed failed', async () => {
  const s = await update('Update now');
  await heading('The last Update ended with failures.').waitFor({ timeout: 20_000 });
  console.log('     ', JSON.stringify({ update: s.update, failures: s.failures, feeds: s.feeds }));
  await page.getByRole('link', { name: '1 feed failed' }).click();
  await page.getByRole('row', { name: /Feed fails \(IPv4\)/ }).waitFor();
  await shot('4-failed');
});
for (const kind of ['Scheduled feeds', 'All feeds', 'All feeds and country data', 'Process again']) {
  await step(`More options: ${kind}`, async () => {
    const more = page.getByRole('button', { name: 'More options' });
    if (await more.getAttribute('aria-expanded') !== 'true') await more.click();
    await page.getByRole('radio', { name: new RegExp(`^${kind}($|[A-Z])`) }).first().check();
    if (kind === 'All feeds') await shot('5-more');
    await update('Start Update');
  });
}
await step('a saved schedule that is not applied is named as such', async () => {
  await settings(false);
  await page.reload();
  await sees('In the saved settings, scheduled Updates are off.'); await sees(/The next check for feeds that are due is at/);
  await sees('An Update uses the settings in effect, not the changes that wait to be applied.');
  await shot('6-not-applied');
});
await step('the feed mended, and All feeds: the last Update succeeded', async () => {
  await settings(true);
  const saved = (await api(page, 'GET', '/api/v1/config/pfblockerng/ipFeeds')).items.find((f) => f.value.id === feeds.fails);
  const { id, ...value } = saved.value;
  await (await applied([{ op: 'replace', collection: 'pfblockerng.ipFeeds', id, expectedVersion: saved.version, value: { ...value, source: 'http://192.168.1.253/works.txt?2' } }]))();
  await page.reload();
  await page.getByRole('button', { name: 'More options' }).click();
  await page.getByRole('radio', { name: /^All feeds$/ }).check();
  await update('Start Update');
  await heading('The last Update succeeded.').waitFor({ timeout: 20_000 });
  await sees('No list or feed failed in the last Update that tried it.');
  await shot('7-succeeded');
});
await step('Change the schedule leads to General', async () => { await page.getByRole('link', { name: 'Change the schedule' }).click(); await page.getByRole('heading', { level: 2, name: 'General' }).waitFor(); });
await browser.close(); process.exit(bad ? 1 : 0);
