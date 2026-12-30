import type { EngineMessage } from '../i18n';
import type { Apply, Session, SyncStatus } from '../types';

export const session = (capabilities: string[]): Session => ({
  account: { id: '0657cce4-d4f9-4d1e-9cae-53a99855bb10', login: 'admin', displayName: 'Administrator' },
  capabilities, csrfToken: 'csrf', expiresAt: '2026-11-16T12:00:00Z', idleTimeoutSeconds: 1800
});

export const apply = (fields: Partial<Apply>): Apply => ({
  id: '1', savedVersion: '3', state: 'confirmed', previous: null, createdAt: '2026-11-21T10:00:00Z', confirmTimeoutSeconds: 120, files: [], ...fields,
});

export const pointers = { confirmed: null, lastKnownGood: null, pending: null, live: null };

// plain is text as the engine sends it from elsewhere: common.detail, its English a fallback the page must not show, so
// a test proves the catalog lookup.
export const plain = (text: string): EngineMessage => ({ message: 'English fallback', key: 'common.detail', params: { detail: text } });

// syncStatus is GET /api/v1/sync before the settings repository is set up, with the given fields.
export const syncStatus = (fields: Partial<SyncStatus> = {}): SyncStatus => ({
  enabled: false, repositoryUrl: '', hostKey: '', hostKeyFingerprint: '', nodeName: '', role: 'active', identity: false, identityExported: false,
  deployKey: '', signingKey: '', head: '', savedVersion: '', allowedSigners: [], accepted: '', unpushed: 0, netplane: false, ...fields,
});
