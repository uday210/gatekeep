import type { Category, Connector } from './types.js';
import { argocd, cloudflare, gitlab, grafana, jenkins, native, nextcloud, outline, salesforce, spa, vault, web } from './oidc.js';
import {
  asana,
  atlassian,
  aws,
  docker,
  dropbox,
  figma,
  github,
  googleWorkspace,
  hubspot,
  notion,
  salesforceSaml,
  samlCustom,
  sentry,
  servicenow,
  slack,
  tableau,
  workday,
  zendesk,
  zoom,
} from './saml.js';
import { COMMON_TROUBLE } from './ui.js';

export * from './types.js';

export const CATEGORIES: Category[] = ['CRM & support', 'Collaboration', 'Engineering', 'Cloud & security', 'IT & HR', 'Analytics'];

export const CONNECTORS: Connector[] = [
  // CRM & support
  salesforce,
  salesforceSaml,
  hubspot,
  zendesk,
  // Collaboration
  slack,
  googleWorkspace,
  zoom,
  notion,
  asana,
  figma,
  dropbox,
  outline,
  nextcloud,
  // Engineering
  github,
  gitlab,
  atlassian,
  grafana,
  argocd,
  jenkins,
  sentry,
  docker,
  // Cloud & security
  aws,
  cloudflare,
  vault,
  // IT & HR
  servicenow,
  workday,
  // Analytics
  tableau,
  // Build your own
  web,
  spa,
  native,
  samlCustom,
];

export const connectorById = (id: string | null | undefined) => CONNECTORS.find((c) => c.id === id) ?? web;

export const connectorLabel = (c: Connector) =>
  c.kind === 'integration' ? `${c.name} integration` : c.name.replace(/^\w/, (m) => m.toUpperCase());

/** App-specific troubleshooting first, then the protocol's common issues. */
export const troubleFor = (c: Connector) => [...(c.troubleshooting ?? []), ...COMMON_TROUBLE[c.protocol]];

export { COMMON_TROUBLE };
