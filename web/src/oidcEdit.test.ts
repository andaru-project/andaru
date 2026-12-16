import { expect, it } from 'vitest';
import { ApiError } from './api';
import { checkOidc, oidcDraftOf, oidcErrors, oidcPayload, oidcUrls, storedClientSecret } from './oidcEdit';
import type { OidcSettings, Snapshot } from './types';

const saved: OidcSettings = {
  issuer: 'https://auth.example.net', clientId: 'andaru', clientSecret: { secret: 'oidc_client_1', isSet: true, version: '4' },
  scopes: ['openid', 'groups'], groupsClaim: 'groups', roles: [{ group: 'network-admins', role: 'administrator' }],
};

it('keeps the stored client secret unless another is typed', () => {
  const draft = oidcDraftOf(saved);
  expect(draft.clientSecret).toBe('');
  expect(oidcPayload(draft, saved)).toEqual({
    issuer: 'https://auth.example.net', clientId: 'andaru', clientSecret: {}, scopes: ['openid', 'groups'], groupsClaim: 'groups',
    roles: [{ group: 'network-admins', role: 'administrator' }],
  });
  expect(oidcPayload({ ...draft, clientSecret: 'example' }, saved).clientSecret).toEqual({ secret: 'oidc_client_1', set: 'example', expectedVersion: '4' });
  expect(oidcPayload({ ...draft, clientSecret: 'example' }, null).clientSecret).toEqual({ secret: expect.stringMatching(/^oidc_client/), set: 'example', expectedVersion: '0' });
});

it('sends a group as typed, and leaves out what is blank for the engine to fill in', () => {
  const draft = { ...oidcDraftOf(null), issuer: ' https://auth.example.net ', clientId: ' andaru ', scopes: '  ', groupsClaim: ' ', roles: [{ key: 1, group: 'Staff ', role: 'viewer' }] };
  const payload = oidcPayload(draft, null);
  expect(payload).toEqual({ issuer: 'https://auth.example.net', clientId: 'andaru', clientSecret: {}, roles: [{ group: 'Staff ', role: 'viewer' }] });
});

it('makes a form of settings with empty or missing values', () => {
  const draft = oidcDraftOf({ issuer: '', clientId: '', roles: null, scopes: null } as unknown as OidcSettings);
  expect(draft).toMatchObject({ issuer: '', scopes: 'openid profile groups', groupsClaim: 'groups', roles: [{ group: '', role: '' }] });
  expect(oidcDraftOf({ ...saved, roles: [{}] } as unknown as OidcSettings).roles).toMatchObject([{ group: '', role: '' }]);
});

it('asks for the client secret unless a usable one is stored', () => {
  expect(storedClientSecret(null)).toBeUndefined();
  expect(storedClientSecret({ ...saved, clientSecret: undefined } as unknown as OidcSettings)).toBeUndefined();
  expect(storedClientSecret(saved)).toBe('set');
  const lost = { ...saved, clientSecret: { secret: 'oidc_client_1', isSet: false, unresolved: true, version: '4' } };
  expect(storedClientSecret(lost)).toBe('unresolved');
  expect([...checkOidc(oidcDraftOf(saved), saved).keys()]).toEqual([]);
  expect([...checkOidc(oidcDraftOf(lost), lost).keys()]).toEqual(['clientSecret']);
  expect([...checkOidc(oidcDraftOf(null), null).keys()]).toEqual(['issuer', 'clientId', 'clientSecret', 'roles/0/group', 'roles/0/role']);
});

it('maps refusals of the section and of the whole configuration onto the same fields', () => {
  const detail = (path: string) => ({ path, message: `refused ${path}` });
  const error = new ApiError(400, 'INVALID', 'Refused.', [detail('/issuer'), detail('/oidc/roles/1/role'), detail('/oidc/clientSecret/set'), detail('/scopes/0')]);
  expect([...oidcErrors(error).keys()].sort()).toEqual(['clientSecret', 'issuer', 'roles/1/role', 'scopes']);
});

it('lists a redirect URI for each static management address and for the address in use, and one logout URL', () => {
  const value = (ipv4: object | undefined) => ({ management: { segment: 'm' }, segments: [{ id: 'other', addressing: { ipv4: { mode: 'static', addresses: ['198.51.100.1/24'] } } }, { id: 'm', addressing: { ipv4 } }] }) as unknown as Snapshot['value'];
  const at = (origin: string) => `${origin}/api/v1/session/oidc/callback`;
  const fixed = value({ mode: 'static', addresses: ['192.0.2.1/24', '192.0.2.2/24'] });
  const logout = (origin: string) => `${origin}/api/v1/session/oidc/logout`;
  expect(oidcUrls(fixed, 'https://198.51.100.9:8443')).toEqual({
    redirectUris: [at('https://192.0.2.1:8443'), at('https://192.0.2.2:8443'), at('https://198.51.100.9:8443')], logoutUrl: logout('https://192.0.2.1:8443'),
  });
  expect(oidcUrls(fixed, 'https://192.0.2.1:8443').redirectUris).toHaveLength(2);
  expect(oidcUrls(value(undefined), 'https://192.0.2.9:8443')).toEqual({ redirectUris: [at('https://192.0.2.9:8443')], logoutUrl: logout('https://192.0.2.9:8443') });
  expect(oidcUrls(undefined, 'http://localhost')).toEqual({ redirectUris: [], logoutUrl: undefined });
});

it('lists no address for a management segment or an address that is missing or empty', () => {
  const value = (management: object | undefined, id: string | undefined, addresses: unknown) => ({ management, segments: [{ id, addressing: { ipv4: { mode: 'static', addresses } } }] }) as unknown as Snapshot['value'];
  const none = { redirectUris: [], logoutUrl: undefined };
  for (const management of [undefined, {}, { segment: '' }]) {
    expect(oidcUrls(value(management, management && 'segment' in management ? '' : undefined, ['192.0.2.1/24']), 'http://localhost')).toEqual(none);
  }
  expect(oidcUrls(value({ segment: 'm' }, 'm', ['', null, '/24']), 'http://localhost')).toEqual(none);
  expect(oidcUrls(value({ segment: 'm' }, 'm', ['', null, '192.0.2.1/24']), 'http://localhost').logoutUrl).toBe('https://192.0.2.1:8443/api/v1/session/oidc/logout');
  expect(oidcUrls(value({ segment: 'm' }, 'm', null), 'http://localhost')).toEqual(none);
});
