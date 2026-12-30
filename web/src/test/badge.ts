// badgeColor is the name of the color that the badge with text element has, such as red.
export const badgeColor = (text: Element) =>
  /--mantine-color-([a-z]+)/.exec(text.closest<HTMLElement>('.mantine-Badge-root')!.style.getPropertyValue('--badge-color'))?.[1];
