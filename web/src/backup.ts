import { t } from './i18n';
import type { BackupStore, RestorePreviewResponse } from './types';

// Leaves 80 KiB (backupOptionsMax + multipart framing) below internal/web/proxy.go's 17 MiB maxProxyBody.
export const maxBackupUploadBytes = 17 * 1024 * 1024 - 80 * 1024;
// Floored display label so the stated limit never exceeds the enforced byte cap.
export const maxBackupUploadLabel = `${(Math.floor((maxBackupUploadBytes / (1024 * 1024)) * 10) / 10).toFixed(1)} MiB`;
export const maxPassphraseBytes = 1024;
// The fewest characters a new archive's or identity file's passphrase has, as the engine checks it.
export const minPassphraseChars = 12;

export interface BackupStoreInfo {
  label: string;
  description: string;
  changes: 'configurationChanges' | 'secretChanges' | 'userChanges' | 'credentialChanges' | 'netplaneChanges';
}

export const backupStores: Record<BackupStore, BackupStoreInfo> = {
  configuration: {
    label: t('backups.store.configuration.label'),
    description: t('backups.store.configuration.description'),
    changes: 'configurationChanges',
  },
  configurationSecrets: {
    label: t('backups.store.configurationSecrets.label'),
    description: t('backups.store.configurationSecrets.description'),
    changes: 'secretChanges',
  },
  users: {
    label: t('backups.store.users.label'),
    description: t('backups.store.users.description'),
    changes: 'userChanges',
  },
  userCredentials: {
    label: t('backups.store.userCredentials.label'),
    description: t('backups.store.userCredentials.description'),
    changes: 'credentialChanges',
  },
  netplane: {
    label: t('backups.store.netplane.label'),
    description: t('backups.store.netplane.description'),
    changes: 'netplaneChanges',
  },
};

export const backupStoreOrder = Object.keys(backupStores) as BackupStore[];

const utf8Encoder = new TextEncoder();

export function validateBackupPassphrase(passphrase: string): string | undefined {
  if (passphrase.length === 0) return t('backups.passphrase.empty');
  if (passphrase.includes('\0')) return t('backups.passphrase.nullBytes');
  if (utf8Encoder.encode(passphrase).length > maxPassphraseBytes) {
    return t('backups.passphrase.tooLong', { max: maxPassphraseBytes });
  }
  return undefined;
}

// validateNewBackupPassphrase checks a passphrase a new archive or sync identity file is encrypted to; one that opens
// an existing file may be shorter.
export function validateNewBackupPassphrase(passphrase: string): string | undefined {
  const invalid = validateBackupPassphrase(passphrase);
  if (invalid) return invalid;
  // Characters as the engine counts them: code points, not UTF-16 units.
  if (Array.from(passphrase).length < minPassphraseChars) return t('backups.passphrase.tooShort', { min: minPassphraseChars });
  return undefined;
}

export function backupFilename(
  hostname: string | undefined,
  savedVersion: string,
  capturedAt: string,
  encrypted: boolean,
): string {
  const hostSlug = (hostname ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'andaru';
  const parsed = capturedAt ? new Date(capturedAt) : null;
  const stamp = parsed && !Number.isNaN(parsed.getTime())
    ? parsed.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z').replace('T', '-')
    : '';
  const parts = ['andaru-backup', hostSlug, ...(savedVersion ? [`v${savedVersion}`] : []), ...(stamp ? [stamp] : [])];
  return `${parts.join('-')}.${encrypted ? 'age' : 'zip'}`;
}

export function restoreBlockers(preview: RestorePreviewResponse): string[] {
  const blockers: string[] = [];
  if (preview.blockingSecrets.length > 0) {
    blockers.push(t('backups.blocker.secrets', { secrets: preview.blockingSecrets.join(', ') }));
  }
  if (preview.missingRoleIds.length > 0) {
    blockers.push(t('backups.blocker.roles', { roles: preview.missingRoleIds.join(', ') }));
  }
  if (preview.requiresRootAdministrator) {
    blockers.push(t('backups.blocker.administrator'));
  }
  return blockers;
}
