import { VisuallyHidden } from '@mantine/core';
import { t } from '../i18n';

// A pencil to start arranging, a tick to finish: the button's words say the same.
export function EditMark({ editing }: { editing: boolean }) {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={editing ? 'M3 8.5l3.5 3.5L13 4.5' : 'M2.5 13.5l.7-3L10.5 3.2a1.4 1.4 0 0 1 2 0l.3.3a1.4 1.4 0 0 1 0 2L5.5 12.8z'} />
    </svg>
  );
}

// Dots in two columns: the sign for "drag here".
export function Grip() {
  return (
    <svg width="12" height="18" viewBox="0 0 12 18" fill="currentColor" aria-hidden="true">
      {[3, 9, 15].flatMap((y) => [3, 9].map((x) => <circle key={`${x} ${y}`} cx={x} cy={y} r="1.6" />))}
    </svg>
  );
}

// Bell mark for the header notification count.
export function Bell() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12.5 11H3.5c.8-.9 1.2-2 1.2-3.5a3.3 3.3 0 0 1 6.6 0c0 1.5.4 2.6 1.2 3.5Z" />
      <path d="M6.5 13a1.6 1.6 0 0 0 3 0" />
    </svg>
  );
}

// Person silhouette for the header account menu.
export function UserMark() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="8" cy="4.8" r="2.4" />
      <path d="M2.8 14c.6-2.5 2.7-4 5.2-4s4.6 1.5 5.2 4" />
    </svg>
  );
}

// Triangle for starting an add-on's unit.
export function PlayMark() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <path d="M4.5 2.8v10.4a.6.6 0 0 0 .9.5l8.3-5.2a.6.6 0 0 0 0-1L5.4 2.3a.6.6 0 0 0-.9.5Z" />
    </svg>
  );
}

// Square for stopping it.
export function StopMark() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <rect x="3.5" y="3.5" width="9" height="9" rx="1" />
    </svg>
  );
}

// Circular arrow for restarting it.
export function RestartMark() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M13 8a5 5 0 1 1-1.5-3.6" />
      <path d="M12 1.8v2.9H9.1" />
    </svg>
  );
}

// Shield for an add-on that runs privileged.
export function ShieldMark() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M8 1.8 2.8 3.8v3.9c0 3.2 2.2 5.6 5.2 6.5 3-.9 5.2-3.3 5.2-6.5V3.8Z" />
    </svg>
  );
}

export function WarningMark() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M8 2 1.6 13.5h12.8ZM8 6.5v3.2M8 11.7v.1" />
    </svg>
  );
}

// Red dot on a tab with a refused save or field.
export function ErrorDot() {
  return <><span className="addon-error-dot" aria-hidden="true" /><VisuallyHidden>{t('addons.form.tab.hasErrors')}</VisuallyHidden></>;
}
