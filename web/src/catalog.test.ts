import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import ts from 'typescript';
import { expect, it } from 'vitest';
import en from './locales/en.json';

const web = resolve(import.meta.dirname, '..');

// catalogArgs.ts types every t() call, so it must follow en.json: npm run catalog:types rewrites it.
it('has catalogArgs.ts as scripts/catalog-types.mjs writes it', () => {
  const fresh = execFileSync(process.execPath, [resolve(web, 'scripts/catalog-types.mjs'), '--print'], { encoding: 'utf8' });
  expect(readFileSync(resolve(import.meta.dirname, 'catalogArgs.ts'), 'utf8') === fresh, 'catalogArgs.ts is stale: run npm run catalog:types').toBe(true);
});

// literals are the strings a source file writes, and as patterns its templates that start as a key does (area.…), each
// ${…} matching within one dotted segment; a template such as `${name}.one` would match every key.
function literals(file: string, strings: Set<string>, patterns: RegExp[]) {
  const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const visit = (node: ts.Node) => {
    if (ts.isStringLiteralLike(node)) strings.add(node.text);
    else if (ts.isTemplateExpression(node) && /^[a-z][A-Za-z0-9]*\./.test(node.head.text)) {
      patterns.push(new RegExp(`^${[node.head.text, ...node.templateSpans.map((span) => span.literal.text)].map(escape).join('[^.]*')}$`));
    }
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true));
}

// A key no code names is dead weight a translator still translates. A key counts as used when a string in the source
// is the key, or the base of its plural family, or a template could build it. engine.* keys are the engine's, which
// internal/catalogcheck guards.
it('has no key the web UI does not use', () => {
  const strings = new Set<string>();
  const patterns: RegExp[] = [];
  // readdirSync, not globSync: CI runs Node 20. catalogArgs.ts names every key, so it proves no use.
  for (const file of readdirSync(import.meta.dirname, { recursive: true }) as string[]) {
    // Tests and their helpers prove no use: a key only a test names is still dead on the page.
    if (/\.tsx?$/.test(file) && file !== 'catalogArgs.ts' && !/\.test\.tsx?$/.test(file) && !file.startsWith('test/')) literals(resolve(import.meta.dirname, file), strings, patterns);
  }
  const used = (key: string) => strings.has(key) || patterns.some((pattern) => pattern.test(key));
  const plural = /\.(zero|one|two|few|many|other)$/;
  // A family has both forms en always has; a lone x.other (a label "Other") is a key of its own.
  const family = (key: string) => plural.test(key) && Object.hasOwn(en, key.replace(plural, '.one')) && Object.hasOwn(en, key.replace(plural, '.other'));
  const unused = Object.keys(en).filter((key) => !key.startsWith('engine.') && !used(key) && !(family(key) && used(key.replace(plural, ''))));
  expect(unused).toEqual([]);
});
