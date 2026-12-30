// Kept free beside the chosen tab: as wide as the fade at a cut-off edge (styles.css, --fade-before and --fade-after).
const fade = 32;

// tabRow is the ref of every row of tabs (theme.ts). A row wider than its page scrolls sideways: the chosen tab, and
// one that the keyboard focuses, is brought into view, and the row carries data-more-before and data-more-after while
// tabs are cut off at that side.
export function tabRow(row: HTMLElement | null) {
  if (!row) return;
  // The side where the keyboard's tab reaches the edge does not fade: that tab is always drawn in full.
  const mark = () => {
    const tab = row.querySelector('[role="tab"]:focus-visible')?.getBoundingClientRect();
    const { left, right } = row.getBoundingClientRect();
    const clearBefore = !tab || tab.right < left || tab.left > left + fade - 1;
    const clearAfter = !tab || tab.left > right || tab.right < right - fade + 1;
    row.toggleAttribute('data-more-before', row.scrollLeft > 1 && clearBefore);
    row.toggleAttribute('data-more-after', row.scrollLeft + row.clientWidth < row.scrollWidth - 1 && clearAfter);
  };
  // Not scrollIntoView: it would scroll the page too, to a row further down.
  const show = (shown = row.querySelector('[aria-selected="true"]')) => {
    const tab = shown?.getBoundingClientRect();
    const { left, right, width } = row.getBoundingClientRect();
    if (tab) {
      const room = Math.max(0, Math.min(fade, (width - tab.width) / 2));
      // A tab wider than the row shows its start.
      if (tab.left < left + room || tab.width > width) row.scrollLeft += tab.left - left - room;
      else if (tab.right > right - room) row.scrollLeft += tab.right - right + room;
    }
    mark();
  };
  // Browsers leave a tab that is partly in view where it is. Only for the keyboard: a tab that moved away between
  // pressing and releasing the mouse would miss its click.
  const focused = ({ target }: FocusEvent) => {
    if (target instanceof Element && target.matches('[role="tab"]:focus-visible')) show(target);
  };
  // Also when a tab's text changes: a count that arrives late would push the chosen tab out of view.
  const changes = new MutationObserver(() => show());
  changes.observe(row, { attributeFilter: ['aria-selected'], characterData: true, childList: true, subtree: true });
  const size = new ResizeObserver(() => show());
  size.observe(row);
  row.addEventListener('scroll', mark, { passive: true });
  row.addEventListener('focusin', focused);
  row.addEventListener('focusout', mark);
  return () => {
    changes.disconnect();
    size.disconnect();
    row.removeEventListener('scroll', mark);
    row.removeEventListener('focusin', focused);
    row.removeEventListener('focusout', mark);
  };
}
