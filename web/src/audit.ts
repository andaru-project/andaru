import { t } from './i18n';
import type { AuditEvent } from './types';

// The actions internal/audit records (model.go), each with its text; a newer engine's action shows as it is sent.
const actionKeys = {
  'login.success': 'audit.action.login.success',
  'login.failure': 'audit.action.login.failure',
  'login.backoff': 'audit.action.login.backoff',
  'session.logout': 'audit.action.session.logout',
  'session.revoked': 'audit.action.session.revoked',
  'permission.denied': 'audit.action.permission.denied',
  'account.created': 'audit.action.account.created',
  'account.updated': 'audit.action.account.updated',
  'account.disabled': 'audit.action.account.disabled',
  'account.deleted': 'audit.action.account.deleted',
  'password.changed': 'audit.action.password.changed',
  'token.created': 'audit.action.token.created',
  'token.revoked': 'audit.action.token.revoked',
  'secret.exported': 'audit.action.secret.exported',
  'configuration.saved': 'audit.action.configuration.saved',
  'configuration.applied': 'audit.action.configuration.applied',
  'configuration.confirmed': 'audit.action.configuration.confirmed',
  'configuration.rollback': 'audit.action.configuration.rollback',
  'backup.restored': 'audit.action.backup.restored',
  'setup.completed': 'audit.action.setup.completed',
  'audit.queried': 'audit.action.audit.queried',
  'audit.health': 'audit.action.audit.health',
  'audit.retention_pruned': 'audit.action.audit.retention_pruned',
  'addon.staged': 'audit.action.addon.staged',
  'addon.unstaged': 'audit.action.addon.unstaged',
  'addon.started': 'audit.action.addon.started',
  'addon.stopped': 'audit.action.addon.stopped',
  'addon.restarted': 'audit.action.addon.restarted',
  'certificate.created': 'audit.action.certificate.created',
  'certificate.imported': 'audit.action.certificate.imported',
  'certificate.deleted': 'audit.action.certificate.deleted',
  'certificate.renewed': 'audit.action.certificate.renewed',
  'certificate.revoked': 'audit.action.certificate.revoked',
  'acme.order.triggered': 'audit.action.acme.order.triggered',
  'vpn.wireguard.psk_exported': 'audit.action.vpn.wireguard.psk_exported',
  'vpn.ipsec.initiated': 'audit.action.vpn.ipsec.initiated',
  'vpn.ipsec.terminated': 'audit.action.vpn.ipsec.terminated',
  'vpn.openvpn.client_disconnected': 'audit.action.vpn.openvpn.client_disconnected',
  'vpn.openvpn.profile_exported': 'audit.action.vpn.openvpn.profile_exported',
  'upnp.mappings_cleared': 'audit.action.upnp.mappings_cleared',
  'ddns.update': 'audit.action.ddns.update',
  'pfblockerng.update': 'audit.action.pfblockerng.update',
  'pfblockerng.catalog_accepted': 'audit.action.pfblockerng.catalog_accepted',
  'pfblockerng.unlocked': 'audit.action.pfblockerng.unlocked',
  'pfblockerng.locked': 'audit.action.pfblockerng.locked',
  'sync.settings_changed': 'audit.action.sync.settings_changed',
  'sync.identity_generated': 'audit.action.sync.identity_generated',
  'sync.enabled': 'audit.action.sync.enabled',
  'sync.disabled': 'audit.action.sync.disabled',
  'factory_reset.started': 'audit.action.factory_reset.started',
  'update.reverted': 'audit.action.update.reverted',
} as const;

// The engine records a wrong password as a failed sign-in: the system's when somebody signs in, and an account's when
// the signed-in account is asked for its own again, which is no sign-in (checkPassword in internal/engine).
const promptKeys = {
  'login.failure': 'audit.action.prompt.failure',
  'login.backoff': 'audit.action.prompt.backoff',
} as const;

export function auditActionLabel(action: string, actor?: AuditEvent['actor']): string {
  if (actor?.kind === 'account' && Object.hasOwn(promptKeys, action)) return t(promptKeys[action as keyof typeof promptKeys]);
  return Object.hasOwn(actionKeys, action) ? t(actionKeys[action as keyof typeof actionKeys]) : action || '—';
}

// Who acted, as a person reads it: an account by its login, the engine itself as the system. An account the engine
// no longer knows, or a token, goes by the start of its ID.
export function auditActorLabel(actor: AuditEvent['actor']): string {
  const id = (actor.id ?? '').slice(0, 8);
  switch (actor.kind) {
    case 'system':
      return t('audit.actor.system');
    case 'account':
      return actor.name || (id ? t('audit.actor.account', { id }) : t('audit.actor.accountUnknown'));
    case 'token':
      return id ? t('audit.actor.token', { id }) : t('audit.actor.tokenUnknown');
    default:
      return [actor.kind, actor.id].filter(Boolean).join(':') || '—';
  }
}
