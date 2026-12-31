import { screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ApiClient, ApiError, deleteFailure, reportError, saveFailure } from '../api';
import { fetchQueue } from '../test/fetch';
import { render } from '../test/render';
import { SaveAlert } from './SaveAlert';

const show = (status: number, code = status === 502 ? 'BACKEND_UNAVAILABLE' : 'CODE') => {
  const error = new ApiError(status, code, 'The answer of the server.');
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

  it('tells a save that lost its connection from a read before it that did', async () => {
    fetchQueue(new TypeError('network failed'), new TypeError('network failed'));
    const api = new ApiClient('csrf');
    const said = async (request: Promise<unknown>) => saveFailure(await request.catch((error: unknown) => error), new Map(), 'zone');
    expect(await said(api.orderRules([], '1'))).toContain('to see what is saved before you try again');
    expect(await said(api.links())).not.toContain('to see what is saved');
  });

  it('takes an answer that broke off for a lost one, also when it began with success', async () => {
    const cut = new Response('{"value"', { status: 200 });
    vi.spyOn(cut, 'json').mockRejectedValue(new TypeError('network error'));
    fetchQueue(cut);
    const error = await new ApiClient('csrf').orderRules([], '1').catch((e: unknown) => e);
    expect(saveFailure(error, new Map(), 'zone')).toContain('to see what is saved before you try again');
  });

  it('says that a refused save was not saved, and why', () => {
    const alert = show(409);
    expect(alert).toHaveAccessibleName('The zone was not saved');
    expect(alert).toHaveTextContent('The answer of the server.');
  });

  it('names an earlier save as one that may have changed it, as its answer may have been lost', () => {
    expect(show(412)).toHaveTextContent('This zone was changed by someone else, or by an earlier save of yours, while it was open here.');
  });

  it('takes a 502 for a lost answer only when it is not the engine that says it', () => {
    expect(show(502, 'HTTP_502')).toHaveAccessibleName('Your changes may have been saved');
  });

  it('calls a failure one that the engine itself answers with 502', () => {
    const alert = show(502, 'HOSTNAME_FAILED');
    expect(alert).toHaveAccessibleName('The zone was not saved');
    expect(alert).toHaveTextContent('The answer of the server.');
  });

  describe('for an action', () => {
    const said = async (request: Promise<unknown>) => {
      let text = '';
      reportError(await request.catch((error: unknown) => error), vi.fn(), (message) => { text = message; });
      return text;
    };
    const lost = 'check before you try again';

    it('does not call it failed when its answer was lost', async () => {
      fetchQueue(new TypeError('network failed'));
      render(<SaveAlert title="The rules were not changed">{await said(new ApiClient('csrf').orderRules([], '1'))}</SaveAlert>);
      const alert = screen.getByRole('alert');
      expect(alert).toHaveAccessibleName('This may have been done');
      expect(alert).toHaveTextContent(lost);
      expect(alert).not.toHaveTextContent('anything you typed');
      expect(alert.style.getPropertyValue('--alert-color')).toContain('yellow');
    });

    it('says so for a delete as well, and otherwise what a save says', () => {
      expect(deleteFailure(new ApiError(0, 'DISCONNECTED', 'No connection.'), 'route')).toContain(lost);
      expect(deleteFailure(new ApiError(412, 'VERSION_MISMATCH', 'Changed.'), 'route')).toContain('This route was changed by someone else');
      expect(deleteFailure(new ApiError(409, 'IN_USE', 'In use.'), 'route')).toBe('In use.');
    });

    it('does not say it of a request that changes nothing, by GET or by POST', async () => {
      const api = new ApiClient('csrf');
      for (const read of [() => api.links(), () => api.generateWireguardKeypair(), () => api.upgradePreview(), () => api.createBackup({} as never)]) {
        fetchQueue(new TypeError('network failed'));
        expect(await said(read())).toBe('Cannot reach the Andaru service. Check the connection and try again.');
      }
    });
  });
});
