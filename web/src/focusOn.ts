// Only while it has the focus can an element that is no control take it: Safari gives a click on a button to the nearest
// element around it that can.
export function focusOn(target: HTMLElement) {
  if (target.tabIndex < 0 && !target.hasAttribute('tabindex')) {
    target.tabIndex = -1;
    // In a window that loses the focus the element is still the active one, and has it again with the window.
    target.onblur = () => { if (document.activeElement !== target) target.removeAttribute('tabindex'); };
  }
  target.focus({ preventScroll: true });
}
