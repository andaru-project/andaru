import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiError, saveFailure } from '../api';
import { render } from '../test/render';
import { SaveAlert } from './SaveAlert';

const show = (status: number) => {
  const error = new ApiError(status, 'CODE', 'The answer of the server.');
  render(<SaveAlert title="The zone was not saved">{saveFailure(error, new Map(), 'zone')}</SaveAlert>);
  return screen.getByRole('alert');
};

describe('SaveAlert', () => {
  it.each([0, 502, 504])('does not call a save refused whose answer was lost (%i)', (status) => {
    const alert = show(status);
    expect(alert).toHaveAccessibleName('Your changes may have been saved');
    expect(alert).toHaveTextContent('reload this page in the browser to see what is saved before you try again');
    expect(alert).not.toHaveTextContent('The zone was not saved');
    expect(alert.style.getPropertyValue('--alert-color')).toContain('yellow');
  });

  it('says that a refused save was not saved, and why', () => {
    const alert = show(409);
    expect(alert).toHaveAccessibleName('The zone was not saved');
    expect(alert).toHaveTextContent('The answer of the server.');
  });

  it('names an earlier save as one that may have changed it, as its answer may have been lost', () => {
    expect(show(412)).toHaveTextContent('This zone was changed by someone else, or by an earlier save of yours, while it was open here.');
  });
});
