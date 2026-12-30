// badgeColor is the name of the color that the badge with text element has, such as red.
export const badgeColor = (text: Element) =>
  /--mantine-color-([a-z]+)/.exec(text.closest<HTMLElement>('.mantine-Badge-root')!.style.getPropertyValue('--badge-color'))?.[1];

// dotColor is that of the dot in the badge with text element.
export const dotColor = (text: Element) =>
  /--mantine-color-([a-z]+)/.exec(text.closest<HTMLElement>('.mantine-Badge-root')!.style.getPropertyValue('--badge-dot-color'))?.[1];
