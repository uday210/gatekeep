import type { NavSection } from './html.js';

export const orgAdminNav = (base: string): NavSection[] => [
  {
    items: [
      { key: 'home', href: `${base}/admin`, label: 'Home', icon: 'home' },
      { key: 'apps', href: `${base}/admin/apps`, label: 'Applications', icon: 'apps' },
      { key: 'users', href: `${base}/admin/users`, label: 'Users', icon: 'users' },
      { key: 'groups', href: `${base}/admin/groups`, label: 'Groups', icon: 'group' },
      { key: 'security', href: `${base}/admin/security`, label: 'Security', icon: 'shield' },
      { key: 'branding', href: `${base}/admin/branding`, label: 'Branding', icon: 'palette' },
      { key: 'activity', href: `${base}/admin/activity`, label: 'Activity', icon: 'activity' },
    ],
  },
  {
    label: 'You',
    items: [
      { key: 'portal', href: `${base}/dashboard`, label: 'My apps', icon: 'logIn' },
      { key: 'account', href: `${base}/security`, label: 'Account security', icon: 'key' },
    ],
  },
  { label: 'Help', items: [{ key: 'docs', href: '/docs', label: 'Docs & guides', icon: 'book' }] },
];

export const platformNav: NavSection[] = [
  {
    items: [
      { key: 'orgs', href: '/admin', label: 'Organizations', icon: 'building' },
      { key: 'activity', href: '/admin/activity', label: 'Activity', icon: 'activity' },
    ],
  },
  { label: 'You', items: [{ key: 'account', href: '/admin/security', label: 'Account security', icon: 'key' }] },
  { label: 'Help', items: [{ key: 'docs', href: '/docs', label: 'Docs & guides', icon: 'book' }] },
];
