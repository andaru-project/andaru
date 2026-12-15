import { createContext, useContext } from 'react';

// ProviderAccountContext says whether the signed-in account is a provider account: one that signs in through the OpenID
// Connect provider. It has no password, so what asks for the account's password again is not for it.
export const ProviderAccountContext = createContext(false);

export function useProviderAccount(): boolean {
  return useContext(ProviderAccountContext);
}
