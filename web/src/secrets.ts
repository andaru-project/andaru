// randomHex is bytes random bytes as hex.
export function randomHex(bytes: number): string {
  const buffer = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(buffer);
  return Array.from(buffer, (b) => b.toString(16).padStart(2, '0')).join('');
}

// newSecretName names a new secret: the prefix and 12 random hex digits.
export function newSecretName(prefix: string): string {
  return `${prefix}_${randomHex(6)}`;
}
