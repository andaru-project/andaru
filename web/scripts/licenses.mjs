// licenses takes the list of bundled packages that Vite writes into a bundle (build.license) out of it, and writes each
// one's license text to <bundle>-licenses/<name>@<version>/LICENSE. It fails for a package without one.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const bundle = resolve(process.argv[2]);
const out = `${bundle}-licenses`;
const list = join(bundle, 'licenses.json');

const packages = JSON.parse(readFileSync(list, 'utf8'));
rmSync(list);
rmSync(out, { recursive: true, force: true });
if (packages.length === 0) throw new Error(`${list} names no package`);
const bare = packages.filter(({ text }) => !text).map(({ name, version }) => `${name}@${version}`);
if (bare.length > 0) throw new Error(`no license text: ${bare.join(', ')}`);

for (const { name, version, text } of packages) {
  const id = `${name}@${version}`;
  // Both come from the package itself.
  if (id.split('/').includes('..')) throw new Error(`not a package name: ${id}`);
  const folder = join(out, id);
  mkdirSync(folder, { recursive: true });
  writeFileSync(join(folder, 'LICENSE'), `${text}\n`);
}
