import { Avatar } from '@mantine/core';
import type { AddonSummary } from '../types';

// The catalog icon, loaded only through <img> so its SVG never joins the page DOM; initials when it ships none.
export function AddonIcon({ item, size = 'sm' }: { item: AddonSummary; size?: 'sm' | 'md' }) {
  return (
    <Avatar
      src={item.hasIcon ? `/api/v1/addons/${encodeURIComponent(item.slug)}/icon.svg` : null}
      name={item.name}
      alt=""
      radius="sm"
      size={size}
      color="initials"
    />
  );
}
