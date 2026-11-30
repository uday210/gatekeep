import type { Raw } from '../views/html.js';
import type { IconName } from '../views/icons.js';

export type AuthMethod = 'client_secret_basic' | 'client_secret_post' | 'none';

export type ConnectorField = {
  name: string;
  label: string;
  placeholder?: string;
  hint?: string;
  default?: string;
  /** Returns the normalized value, or an error message. */
  parse: (raw: string) => { value: string } | { error: string };
};

export type QuickstartCtx = {
  appName: string;
  clientId: string;
  publicClient: boolean;
  issuer: string;
  endpoints: { discovery: string; authorization: string; token: string; userinfo: string; jwks: string; endSession: string };
  redirectUris: string[];
  initiateLoginUri: string | null;
  cfg: Record<string, string>;
  links: { credentials: string; users: string; settings: string };
};

export type SamlNameIdSource = 'email' | 'federation_id' | 'id' | 'username';
export type SamlSettings = {
  spEntityId: string;
  acsUrl: string;
  nameIdSource: SamlNameIdSource;
  nameIdFormat: string;
  /** SAML attribute name → Gatekeep user field (see USER_FIELDS). */
  attributes: Record<string, string>;
  relayState?: string | null;
};
export type SamlQuickstartCtx = {
  appName: string;
  idp: { entityId: string; sso: string; metadata: string; certificate: string; init: string };
  certPem: string;
  /** SHA-256 fingerprint of the signing certificate, colon-separated hex. */
  fingerprint: string;
  sp: SamlSettings;
  cfg: Record<string, string>;
  links: { users: string; settings: string; signOn: string };
};

export type Category = 'CRM & support' | 'Collaboration' | 'Engineering' | 'Cloud & security' | 'IT & HR' | 'Analytics';

export type Trouble = { problem: string; fix: Raw };

export type Connector = {
  id: string;
  name: string;
  protocol: 'oidc' | 'saml';
  kind: 'integration' | 'custom';
  available: boolean;
  category?: Category;
  tagline: string;
  /** One or two sentences for the docs page: what users get. */
  overview?: string;
  /** What the admin needs before starting. */
  requirements?: string[];
  troubleshooting?: Trouble[];
  examples?: string;
  color: string;
  mono: string;
  icon?: IconName;
  authMethod: AuthMethod;
  /** OIDC application_type: 'native' allows private-use URI schemes (com.example.app:/cb). */
  applicationType?: 'web' | 'native';
  /** Integration inputs; their values derive the redirect / login URLs (OIDC) or SP settings (SAML). */
  fields?: ConnectorField[];
  derive?: (cfg: Record<string, string>) => { redirectUris: string[]; initiateLoginUri: string | null };
  quickstart?: (q: QuickstartCtx) => Raw;
  samlDerive?: (cfg: Record<string, string>) => SamlSettings;
  samlQuickstart?: (q: SamlQuickstartCtx) => Raw;
};
