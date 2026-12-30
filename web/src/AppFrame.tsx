import { AccordionChevron, ActionIcon, AppShell, Badge, Burger, Button, Group, Image, Menu, Modal, NavLink, Select, Stack, Text, Title, useMantineColorScheme, type MantineColorScheme } from '@mantine/core';
import { useDisclosure } from '@mantine/hooks';
import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from 'react';
import { Link, useLocation, useNavigationType } from 'react-router';
import mark from './andaru-icon.svg';
import { t } from './i18n';
import { formatTimestamp, setTimeZone, timeZoneOptions, useTimeZone } from './timezone';
import { UserMark } from './screens/Marks';

export interface NavGroup {
  label: string;
  items: Array<{ to: string; label: string }>;
}

// The frame Andaru's shell and the standalone Netplane shell share: the header, the account menu, the branch
// navigation and the document title. Each product brings its own pages, header actions and account items.
interface AppFrameProps {
  product: string;
  /** Shown beside the product name in the header and the document title, such as Andaru's host name. */
  subtitle?: string;
  /** The document title while the frame is not mounted; the product name by default. */
  baseTitle?: string;
  pageTitles: Record<string, string>;
  connected: boolean;
  /** Header controls between the connection badge and the account menu. */
  headerActions?: ReactNode;
  accountLabel: string;
  accountTitle?: string;
  /** Account menu items above the appearance choices. */
  accountItems?: ReactNode;
  timeZoneNote: string;
  /** Without it, the account menu has no sign out. */
  onSignOut?: () => void;
  homeLabel: string;
  groups: NavGroup[];
  navBadges?: Record<string, ReactNode>;
  children: ReactNode;
}

const schemes: Array<{ value: MantineColorScheme; label: string }> = [
  { value: 'auto', label: t('frame.scheme.system') },
  { value: 'light', label: t('frame.scheme.light') },
  { value: 'dark', label: t('frame.scheme.dark') },
];

// Only while it has the focus can an element that is no control take it: Safari gives a click on a button to the nearest
// element around it that can.
function focusOn(target: HTMLElement) {
  if (target.tabIndex < 0 && !target.hasAttribute('tabindex')) {
    target.tabIndex = -1;
    // In a window that loses the focus the element is still the active one, and has it again with the window.
    target.onblur = () => { if (document.activeElement !== target) target.removeAttribute('tabindex'); };
  }
  target.focus({ preventScroll: true });
}

// usePageFocus takes whoever follows a link to the new page: to its top, with the focus on its heading, or to the place
// the address names (#id), once the page shows it. An address with a place leads there also when the app opens on it. Going back is left to the browser, and a page that takes the focus to
// a place of its own, such as the field of a dialog it opens, keeps it there.
function usePageFocus(main: RefObject<HTMLElement | null>) {
  const location = useLocation();
  const type = useNavigationType();
  const [seen, setSeen] = useState<{ location: typeof location; arrival?: { newPage: boolean; id: string; left: Element | null } }>(() => {
    const id = location.hash.slice(1);
    return { location, arrival: id ? { newPage: false, id, left: document.activeElement } : undefined };
  });
  if (seen.location !== location) {
    const newPage = seen.location.pathname !== location.pathname;
    const id = location.hash.slice(1);
    // A redirect goes on with the arrival before it; another address of the same page, such as a filter, leaves it be.
    const arrives = type === 'PUSH' ? newPage || id : newPage && seen.arrival;
    const arrival = type === 'POP' ? undefined : arrives ? { newPage, id, left: document.activeElement } : seen.arrival;
    setSeen({ location, arrival });
  }
  const { arrival } = seen;
  const loading = useRef<MutationObserver>(undefined);
  // Before the effect below: the observer of the page before would see the new page first, and act on it.
  useLayoutEffect(() => () => loading.current?.disconnect(), [arrival]);
  useEffect(() => {
    if (!arrival || !main.current) return;
    const { newPage, id, left } = arrival;
    // Whether the focus went elsewhere since: the page's own effects run before this one.
    const taken = () => document.activeElement !== left && document.activeElement !== document.body;
    if (taken()) return;
    if (newPage) window.scrollTo(0, 0);
    // The heading of a page that could not be read goes away when it is read at last: the one after it takes over.
    let landed: HTMLElement | undefined;
    // Says whether the focus is out of this arrival's hands.
    const land = () => {
      if (landed?.isConnected) return document.activeElement !== landed;
      if (landed ? document.activeElement !== document.body : taken()) return true;
      const target = id ? document.getElementById(id) : main.current?.querySelector('h2');
      if (!target) return false;
      if (id && !landed) target.scrollIntoView();
      focusOn(target);
      landed = target;
      return false;
    };
    if (land()) return;
    const observer = new MutationObserver(() => { if (land()) observer.disconnect(); });
    observer.observe(main.current, { childList: true, subtree: true });
    loading.current = observer;
  }, [arrival, main]);
}

export function AppFrame({ product, subtitle, baseTitle = product, pageTitles, connected, headerActions, accountLabel, accountTitle, accountItems, timeZoneNote, onSignOut, homeLabel, groups, navBadges = {}, children }: AppFrameProps) {
  const { colorScheme, setColorScheme } = useMantineColorScheme();
  const timeZone = useTimeZone();
  const [timeZoneAt, setTimeZoneAt] = useState<number | null>(null);
  const zoneChoices = useMemo(() => (timeZoneAt !== null ? timeZoneOptions(timeZone) : []), [timeZoneAt, timeZone]);
  const [opened, { toggle, close }] = useDisclosure();
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  usePageFocus(main);

  const normalizedPath = pathname.endsWith('/') && pathname.length > 1 ? pathname.slice(0, -1) : pathname;
  const isNavItemActive = (to: string) =>
    normalizedPath === to
    || (to === '/network/devices' && normalizedPath.startsWith('/network/devices/'))
    || (to === '/system/addons' && normalizedPath.startsWith('/system/addons/'));
  // One branch is open at a time, so the tree fits a phone: the one holding the current page, however the page was
  // reached, until another is opened.
  const currentBranch = groups.find((group) => group.items.some((item) => isNavItemActive(item.to)))?.label;
  const [openBranch, setOpenBranch] = useState(currentBranch);
  const [seenPath, setSeenPath] = useState(pathname);
  if (seenPath !== pathname) {
    setSeenPath(pathname);
    if (currentBranch) setOpenBranch(currentBranch);
  }
  const toggleBranch = (label: string) => setOpenBranch(openBranch === label ? undefined : label);
  useEffect(() => {
    const title = pageTitles[normalizedPath]
      ?? (normalizedPath.startsWith('/network/devices/')
        ? t('frame.title.device')
        : normalizedPath.startsWith('/system/addons/')
          ? t('frame.title.addon')
          : undefined);
    document.title = [title, subtitle, product].filter(Boolean).join(' — ');
    return () => { document.title = baseTitle; };
  }, [normalizedPath, subtitle, product, baseTitle, pageTitles]);

  const pageLink = (to: string, label: string, rightSection?: ReactNode) => {
    const active = isNavItemActive(to);
    return <NavLink className="nav-item" key={to} component={Link} to={to} label={label} rightSection={rightSection} active={active} aria-current={active ? 'page' : undefined} onClick={close} />;
  };

  return (
    <AppShell className="app-shell" data-nav-open={opened || undefined} header={{ height: 56 }} navbar={{ width: 240, breakpoint: 900, collapsed: { mobile: !opened } }} padding="md">
      <AppShell.Header className="app-header">
        {/* A click handler, not the address alone: Netplane's page has a <base>, which #main would be read against. */}
        <Button className="skip-link" component="a" href="#main" variant="default" size="xs" onClick={(event) => { event.preventDefault(); close(); window.scrollTo(0, 0); if (main.current) focusOn(main.current); }}>{t('frame.skip')}</Button>
        <Group h="100%" px="md" justify="space-between" wrap="nowrap">
          <Group className="app-brand" gap="sm" wrap="nowrap">
            <Burger className="nav-burger" color="white" opened={opened} onClick={toggle} size="sm" aria-label={opened ? t('frame.navigation.close') : t('frame.navigation.open')} />
            <Image src={mark} alt="" w={28} h={28} />
            <Title className="app-title" order={1} size="h3">{product}</Title>
            {subtitle && <Text className="app-box" size="sm">{subtitle}</Text>}
          </Group>
          <Group className="app-session" gap="sm" wrap="nowrap">
            {/* Connected is the usual state and says so quietly; a lost connection is the one that shouts. */}
            <Badge color={connected ? 'green' : 'red'} variant={connected ? 'dot' : 'filled'} className={connected ? 'quiet-badge' : undefined} role="status">{connected ? t('frame.connected') : t('frame.connectionLost')}</Badge>
            {headerActions}
            <Menu position="bottom-end" floatingStrategy="fixed" width={220} middlewares={{ flip: false, shift: true }} transitionProps={{ duration: 0 }}>
              <Menu.Target>
                <ActionIcon className="account-button" variant="default" size={30} aria-label={accountLabel} title={accountTitle}>
                  <UserMark />
                </ActionIcon>
              </Menu.Target>
              <Menu.Dropdown className="account-menu-dropdown">
                {accountItems && <>{accountItems}<Menu.Divider /></>}
                <Menu.Label>{t('frame.appearance')}</Menu.Label>
                {schemes.map(({ value, label }) => (
                  <Menu.Item key={value} role="menuitemradio" rightSection={colorScheme === value ? <span aria-hidden="true">✓</span> : undefined} aria-checked={colorScheme === value} onClick={() => setColorScheme(value)}>{label}</Menu.Item>
                ))}
                <Menu.Divider />
                <Menu.Item onClick={() => setTimeZoneAt(Date.now())}>{t('frame.timeZone.open')}</Menu.Item>
                {onSignOut && <><Menu.Divider /><Menu.Item onClick={onSignOut}>{t('frame.signOut')}</Menu.Item></>}
              </Menu.Dropdown>
            </Menu>
          </Group>
        </Group>
      </AppShell.Header>
      <AppShell.Navbar className="app-navbar" p="xs" component="nav" aria-label={t('frame.navigation.label')}>
        {pageLink('/', homeLabel)}
        {groups.map((group) => {
          const open = openBranch === group.label;
          return (
            <div key={group.label}>
              {/* A branch label is not a page, so it is a button: an anchor without an address takes no keyboard
                  focus. It holds no children of its own, or NavLink would toggle on the Space key and the browser
                  again on the click that key makes. */}
              {/* A closed branch carries its pages' badges, so pending changes and updates stay in sight. */}
              <NavLink className="nav-branch" component="button" type="button" label={group.label} aria-expanded={open} rightSection={<Group gap={4} wrap="nowrap">{!open && group.items.map((item) => <Fragment key={item.to}>{navBadges[item.to]}</Fragment>)}<AccordionChevron className="nav-chevron" data-open={open || undefined} /></Group>} onClick={() => toggleBranch(group.label)} />
              {open && <div className="nav-children">{group.items.map((item) => pageLink(item.to, item.label, navBadges[item.to]))}</div>}
            </div>
          );
        })}
      </AppShell.Navbar>
      <AppShell.Main ref={main} id="main">
        {children}
      </AppShell.Main>
      <Modal opened={timeZoneAt !== null} onClose={() => setTimeZoneAt(null)} title={t('frame.timeZone.title')} centered lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
        <Stack>
          <Text size="sm" c="dimmed">{timeZoneNote}</Text>
          <Select label={t('frame.timeZone.label')} data={zoneChoices} value={timeZone} searchable allowDeselect={false} onChange={(value) => { if (value) setTimeZone(value); }} />
          {timeZoneAt !== null && <Text size="sm" className="tabular">{t('frame.timeZone.preview', { time: formatTimestamp(timeZoneAt, timeZone) })}</Text>}
          <Group justify="flex-end"><Button variant="default" onClick={() => setTimeZoneAt(null)}>{t('common.done')}</Button></Group>
        </Stack>
      </Modal>
    </AppShell>
  );
}
