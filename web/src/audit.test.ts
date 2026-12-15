import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { auditActionLabel } from './audit';

// Every action the engine records reads as text: one added to internal/audit without its text here fails.
it('names every action internal/audit records', () => {
  const model = readFileSync(resolve(import.meta.dirname, '../../internal/audit/model.go'), 'utf8');
  const actions = [...model.matchAll(/^\s*Action\w+\s+Action = "([^"]+)"$/gm)].map((match) => match[1]);
  expect(actions.length).toBeGreaterThan(40);
  expect(actions.filter((action) => auditActionLabel(action) === action)).toEqual([]);
});

it('tells a wrong password of a signed-in account from a failed sign-in', () => {
  expect(auditActionLabel('login.failure', { kind: 'system', id: 'root' })).toBe('Sign-in failed');
  expect(auditActionLabel('login.failure', { kind: 'account', id: 'a' })).toBe('Password check failed');
  expect(auditActionLabel('login.backoff', { kind: 'account', id: 'a' })).toBe('Password checks paused after failures');
  expect(auditActionLabel('login.success', { kind: 'account', id: 'a' })).toBe('Signed in');
});
