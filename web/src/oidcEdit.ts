import { fieldErrors } from './api';
import { newRowKey } from './dhcpEdit';
import { t } from './i18n';
import { newSecretName } from './secrets';
import { webInterfacePort } from './networkHelpers';
import type { OidcSettings, OidcSettingsWrite, Snapshot } from './types';

export interface OidcDraft {
  issuer: string;
  clientId: string;
  // A secret typed here replaces the stored one; left blank, the stored one is kept.
  clientSecret: string;
  roles: Array<{ key: number; group: string; role: string }>;
  scopes: string;
  groupsClaim: string;
  caCertificate: string;
}

// The engine's own defaults, shown in the form of a new provider.
const defaultScopes = ['openid', 'profile', 'groups'];
const defaultGroupsClaim = 'groups';

export const newOidcRole = () => ({ key: newRowKey(), group: '', role: '' });

// oidcDraftOf is the form for the saved provider, or for a new one.
export function oidcDraftOf(value: OidcSettings | null | undefined): OidcDraft {
  return {
    issuer: value?.issuer ?? '',
    clientId: value?.clientId ?? '',
    clientSecret: '',
    roles: value?.roles?.length ? value.roles.map((r) => ({ key: newRowKey(), group: r.group ?? '', role: r.role ?? '' })) : [newOidcRole()],
    scopes: (value?.scopes?.length ? value.scopes : defaultScopes).join(' '),
    groupsClaim: value?.groupsClaim || defaultGroupsClaim,
    caCertificate: value?.caCertificate ?? '',
  };
}

// storedClientSecret is the saved client secret, which a blank field keeps: set, unresolved (named but its value lost,
// as after a restore), or absent.
export function storedClientSecret(saved: OidcSettings | null | undefined): 'set' | 'unresolved' | undefined {
  const ref = saved?.clientSecret;
  if (!ref?.secret) return undefined;
  return ref.isSet && !ref.unresolved ? 'set' : 'unresolved';
}

export function oidcPayload(draft: OidcDraft, saved: OidcSettings | null | undefined): OidcSettingsWrite {
  const stored = saved?.clientSecret;
  const scopes = draft.scopes.split(/\s+/).filter(Boolean);
  return {
    issuer: draft.issuer.trim(),
    clientId: draft.clientId.trim(),
    clientSecret: draft.clientSecret
      ? { secret: stored?.secret || newSecretName('oidc_client'), set: draft.clientSecret, expectedVersion: stored?.version || '0' }
      : {},
    // A group is compared exactly, so it goes as typed.
    roles: draft.roles.map(({ group, role }) => ({ group, role })),
    ...(scopes.length > 0 ? { scopes } : {}),
    ...(draft.groupsClaim.trim() ? { groupsClaim: draft.groupsClaim.trim() } : {}),
    ...(draft.caCertificate.trim() ? { caCertificate: draft.caCertificate } : {}),
  };
}

// checkOidc catches what the browser can before the engine judges the rest.
export function checkOidc(draft: OidcDraft, saved: OidcSettings | null | undefined): Map<string, string> {
  const found = new Map<string, string>();
  if (!/^https:\/\/[^/]/i.test(draft.issuer.trim())) found.set('issuer', t('oidc.check.issuer'));
  if (!draft.clientId.trim()) found.set('clientId', t('oidc.check.clientId'));
  if (!draft.clientSecret && storedClientSecret(saved) !== 'set') found.set('clientSecret', t('oidc.check.clientSecret'));
  if (draft.roles.length === 0) found.set('roles', t('oidc.check.roles'));
  draft.roles.forEach((row, i) => {
    if (!row.group.trim()) found.set(`roles/${i}/group`, t('oidc.check.group'));
    if (!row.role) found.set(`roles/${i}/role`, t('oidc.check.role'));
  });
  return found;
}

const oidcField = /^(roles\/\d+\/(?:group|role)|issuer|clientId|clientSecret|scopes|groupsClaim|roles|caCertificate)(?:\/|$)/;

// oidcErrors maps the engine's refusals onto the form's fields.
export function oidcErrors(error: unknown): Map<string, string> {
  // The section's own write answers paths below it (/issuer); a batch and the validator name it (/oidc/issuer).
  return fieldErrors(error, (path) => oidcField.exec(path.replace(/^\/oidc(?=\/|$)/, '').replace(/^\//, ''))?.[1] ?? '');
}

// oidcUrls are what to register at the provider: the addresses it may send people back to, one for each address the web
// interface listens on, the management segment's static IPv4 ones (internal/render/web.go), and the one this page is
// open at; and where it reports that it signed someone out, at the first of them, since it takes one.
export function oidcUrls(value: Snapshot['value'] | undefined, origin = window.location.origin): { redirectUris: string[]; logoutUrl?: string } {
  const management = value?.management?.segment;
  const ipv4 = management ? value.segments?.find((s) => s.id === management)?.addressing?.ipv4 : undefined;
  const origins = (ipv4?.mode === 'static' ? ipv4.addresses ?? [] : []).map((a) => a?.split('/')[0]).filter(Boolean).map((a) => `https://${a}:${webInterfacePort}`);
  if (origin.startsWith('https://')) origins.push(origin);
  return {
    redirectUris: [...new Set(origins)].map((o) => `${o}/api/v1/session/oidc/callback`),
    logoutUrl: origins.length > 0 ? `${origins[0]}/api/v1/session/oidc/logout` : undefined,
  };
}
