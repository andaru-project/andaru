// Kept free beside the chosen tab: as wide as the fade at a cut-off edge (styles.css, .mantine-Tabs-list).
const fade = 32;

// tabRow is the ref of every row of tabs (theme.ts). A row wider than its page scrolls sideways: the chosen tab, and
// one that the keyboard focuses, is brought into view, and the row carries data-more-before and data-more-after while
// tabs are cut off at that side.
export function tabRow(row: HTMLElement | null) {
  if (!row) return;
  const mark = () => {
    row.toggleAttribute('data-more-before', row.scrollLeft > 1);
    row.toggleAttribute('data-more-after', row.scrollLeft + row.clientWidth < row.scrollWidth - 1);
  };
  // Not scrollIntoView: it would scroll the page too, to a row further down.
  const show = (shown = row.querySelector('[aria-selected="true"]')) => {
    const tab = shown?.getBoundingClientRect();
    const { left, right } = row.getBoundingClientRect();
    if (tab && tab.left < left + fade) row.scrollLeft += tab.left - left - fade;
    else if (tab && tab.right > right - fade) row.scrollLeft += tab.right - right + fade;
    mark();
  };
  // Browsers leave a tab that is partly in view where it is. Only for the keyboard: a tab that moved away between
  // pressing and releasing the mouse would miss its click.
  const focused = ({ target }: FocusEvent) => {
    if (target instanceof Element && target.matches('[role="tab"]:focus-visible')) show(target);
  };
  const changes = new MutationObserver(() => show());
  changes.observe(row, { attributeFilter: ['aria-selected'], characterData: true, childList: true, subtree: true });
  const size = new ResizeObserver(() => show());
  size.observe(row);
  row.addEventListener('scroll', mark, { passive: true });
  row.addEventListener('focusin', focused);
  return () => {
    changes.disconnect();
    size.disconnect();
    row.removeEventListener('scroll', mark);
    row.removeEventListener('focusin', focused);
  };
}
