import { MantineProvider, Tabs } from '@mantine/core';
import { fireEvent, render } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { act, screen, waitFor } from './test/render';
import { expect, it, vi } from 'vitest';
import { theme } from './theme';

// jsdom lays nothing out: a row 300 px wide holding five tabs of 100 px (or as told), each placed by how far the row is
// scrolled.
const names = ['one', 'two', 'three', 'four', 'five'];
function layOut(width: number) {
  let scrolled = 0;
  vi.spyOn(Element.prototype, 'clientWidth', 'get').mockReturnValue(300);
  vi.spyOn(Element.prototype, 'scrollWidth', 'get').mockReturnValue(5 * width);
  vi.spyOn(Element.prototype, 'scrollLeft', 'get').mockImplementation(() => scrolled);
  vi.spyOn(Element.prototype, 'scrollLeft', 'set').mockImplementation((to) => { scrolled = Math.min(5 * width - 300, Math.max(0, to)); });
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const tab = names.indexOf(this.textContent);
    return tab < 0 ? new DOMRect(0, 0, 300, 44) : new DOMRect(tab * width - scrolled, 0, width, 44);
  });
}

// The app's theme, which puts tabRow on every row of tabs; Mantine's test environment has no transitions.
function row(chosen: string) {
  return (
    <MantineProvider theme={theme} env="test">
      <Tabs value={chosen} activateTabWithKeyboard={false}><Tabs.List>{names.map((name) => <Tabs.Tab key={name} value={name}>{name}</Tabs.Tab>)}</Tabs.List></Tabs>
    </MantineProvider>
  );
}

function mount(chosen: string, width = 100) {
  layOut(width);
  let sized = () => {};
  vi.stubGlobal('ResizeObserver', class { constructor(private callback: () => void) {} observe() { sized = this.callback; } disconnect() {} });
  const view = render(row(chosen));
  act(() => sized());
  return { list: screen.getByRole('tablist'), sized: () => sized(), choose: (next: string) => view.rerender(row(next)) };
}
const cutOff = (list: HTMLElement) => [list.hasAttribute('data-more-before'), list.hasAttribute('data-more-after')];

it('marks the side where the row goes on', () => {
  const { list } = mount('one');
  expect(list.scrollLeft).toBe(0);
  expect(cutOff(list)).toEqual([false, true]);
});

it('opens on the chosen tab, at the end without a mark there', () => {
  const { list } = mount('five');
  expect(list.scrollLeft).toBe(200);
  expect(cutOff(list)).toEqual([true, false]);
});

it('brings a tab chosen later into view, clear of the fade on both sides', async () => {
  const { list, choose } = mount('one');
  choose('three');
  // The third tab ends at 300 px, where the fade of 32 px was.
  await waitFor(() => expect(list.scrollLeft).toBe(32));
  expect(cutOff(list)).toEqual([true, true]);
});

it('brings an earlier tab into view too', async () => {
  const { list, choose } = mount('five');
  choose('two');
  await waitFor(() => expect(list.scrollLeft).toBe(68));
});

it('keeps showing the start of a tab wider than the row', () => {
  const { list, sized } = mount('two', 400);
  expect(list.scrollLeft).toBe(400);
  sized();
  expect(list.scrollLeft).toBe(400);
});

it('follows a row scrolled by hand', () => {
  const { list } = mount('one');
  list.scrollLeft = 200;
  fireEvent.scroll(list);
  expect(cutOff(list)).toEqual([true, false]);
});

// Whether focus came from the keyboard is the browser's to say: jsdom takes any focus for it.
it('brings a tab the keyboard focuses into view', async () => {
  const { list } = mount('one');
  const user = userEvent.setup();
  await user.tab();
  await user.keyboard('{ArrowRight}{ArrowRight}{ArrowRight}');
  expect(screen.getByRole('tab', { name: 'four' })).toHaveFocus();
  expect(list.scrollLeft).toBe(132);
});

it('never fades the tab that has the keyboard', async () => {
  const { list } = mount('one');
  const user = userEvent.setup();
  await user.tab();
  await user.keyboard('{ArrowRight}{ArrowRight}{ArrowRight}');
  expect(cutOff(list)).toEqual([true, true]);
  // The fourth tab ends where the row does.
  list.scrollLeft = 100;
  fireEvent.scroll(list);
  expect(cutOff(list)).toEqual([true, false]);
  await user.tab();
  expect(cutOff(list)).toEqual([true, true]);
});
