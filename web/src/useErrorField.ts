import { useEffect, type RefObject } from 'react';

// signInErrorId names the sign-in card's error, said once above its form.
export const signInErrorId = 'sign-in-error';

// useErrorField points a refused sign-in field at the card's error while invalid holds. Mantine sets the field's
// aria-describedby itself, so the reference is written after each render.
export function useErrorField(ref: RefObject<HTMLInputElement | null>, invalid: boolean) {
  useEffect(() => {
    if (invalid) ref.current?.setAttribute('aria-describedby', signInErrorId);
    else ref.current?.removeAttribute('aria-describedby');
  });
}
