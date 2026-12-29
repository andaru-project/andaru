import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, beforeEach, expect, it } from 'vitest';

let work;
let dist;
beforeEach(() => {
  work = mkdtempSync(join(tmpdir(), 'licenses-'));
  dist = join(work, 'dist');
  mkdirSync(dist);
});
afterEach(() => rmSync(work, { recursive: true, force: true }));

const run = (bundled) => {
  writeFileSync(join(dist, 'licenses.json'), JSON.stringify(bundled));
  execFileSync(process.execPath, [resolve(import.meta.dirname, 'licenses.mjs'), dist], { stdio: 'pipe' });
};

it('writes the license of each bundled package beside the bundle, and takes the list out of what is served', () => {
  mkdirSync(join(work, 'dist-licenses/gone@1.0.0'), { recursive: true });
  run([{ name: '@scope/a', version: '1.2.3', identifier: 'MIT', text: 'The text of a' }, { name: 'b', version: '2.0.0', text: 'The text of b' }]);
  expect(readFileSync(join(work, 'dist-licenses/@scope/a@1.2.3/LICENSE'), 'utf8')).toBe('The text of a\n');
  expect(readFileSync(join(work, 'dist-licenses/b@2.0.0/LICENSE'), 'utf8')).toBe('The text of b\n');
  expect(existsSync(join(work, 'dist-licenses/gone@1.0.0'))).toBe(false);
  expect(existsSync(join(dist, 'licenses.json'))).toBe(false);
});

it('fails for a bundled package without a license text, by its name, and leaves neither the list nor older licenses', () => {
  mkdirSync(join(work, 'dist-licenses/gone@1.0.0'), { recursive: true });
  expect(() => run([{ name: 'a', version: '1.0.0', text: 'The text' }, { name: 'bare', version: '3.0.0', identifier: 'MIT' }])).toThrow(/^Error: no license text: bare@3\.0\.0$/m);
  expect(existsSync(join(dist, 'licenses.json'))).toBe(false);
  expect(existsSync(join(work, 'dist-licenses'))).toBe(false);
});

it('fails when the list names no package', () => {
  expect(() => run([])).toThrow(/^Error: .*names no package$/m);
});

it('refuses a package whose name or version leads out of the folder', () => {
  expect(() => run([{ name: 'a', version: '1/../../dist/assets', text: 'The text' }])).toThrow(/^Error: not a package name: a@1\/\.\.\/\.\.\/dist\/assets$/m);
  expect(existsSync(join(dist, 'assets'))).toBe(false);
});
