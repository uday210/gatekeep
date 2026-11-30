import { sql } from 'drizzle-orm';
import {
  pgTable,
  pgEnum,
  uuid,
  text,
  boolean,
  integer,
  timestamp,
  jsonb,
  primaryKey,
  uniqueIndex,
  index,
  check,
} from 'drizzle-orm/pg-core';

const id = () => uuid('id').primaryKey().defaultRandom();
const tenantId = () =>
  uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' });
const createdAt = () => timestamp('created_at', { withTimezone: true }).notNull().defaultNow();
const updatedAt = () => timestamp('updated_at', { withTimezone: true }).notNull().defaultNow();

export const tenantStatus = pgEnum('tenant_status', ['active', 'suspended']);
export const userStatus = pgEnum('user_status', ['invited', 'active', 'locked', 'suspended']);
export const tenantRole = pgEnum('tenant_role', ['owner', 'admin']);
export const appProtocol = pgEnum('app_protocol', ['oidc', 'saml']);
export const appStatus = pgEnum('app_status', ['active', 'disabled']);
export const keyUse = pgEnum('key_use', ['oidc', 'saml']);
export const keyStatus = pgEnum('key_status', ['next', 'active', 'retired']);
export const mfaType = pgEnum('mfa_type', ['totp', 'email_otp', 'sms_otp', 'webauthn']);
export const integrationKind = pgEnum('integration_kind', ['sms_twilio', 'email_smtp']);
export const actionPurpose = pgEnum('action_purpose', [
  'invite',
  'password_reset',
  'email_verify',
  'otp_login',
  'otp_enroll',
]);

export type MfaPolicy = {
  mode: 'off' | 'optional' | 'required';
  requireForAdmins: boolean;
  allowedFactors: Array<'totp' | 'email_otp' | 'sms_otp' | 'webauthn'>;
};
/** Org branding: logo (served from brand_assets), color, and sign-in page copy. */
export type TenantBranding = {
  // images (served from brand_assets)
  logoUrl?: string;
  iconUrl?: string;
  backgroundUrl?: string;
  // colors
  primaryColor?: string;
  pageColor?: string;
  gradientColor?: string;
  cardColor?: string;
  // look (see OPTIONS in src/branding/theme.ts)
  bgStyle?: string;
  layout?: string;
  cardRadius?: string;
  buttonRadius?: string;
  shadow?: string;
  logoSize?: string;
  font?: string;
  colorScheme?: string;
  topBar?: string;
  // text
  headline?: string;
  subheadline?: string;
  buttonLabel?: string;
  message?: string;
  footerText?: string;
  hideFooter?: boolean;
  helpLabel?: string;
  helpUrl?: string;
  privacyUrl?: string;
  termsUrl?: string;
  dashboardTitle?: string;
  dashboardMessage?: string;
};

export type TenantSettings = {
  mfa?: MfaPolicy;
  passwordMinLength?: number;
  sessionTtlMinutes?: number;
  idleTimeoutMinutes?: number;
};
export const nameIdSource = pgEnum('name_id_source', ['email', 'federation_id', 'username', 'id']);

// ───────────────────────────── Tenancy ─────────────────────────────

export const tenants = pgTable(
  'tenants',
  {
    id: id(),
    slug: text('slug').notNull(),
    name: text('name').notNull(),
    status: tenantStatus('status').notNull().default('active'),
    // The single 'platform' tenant that holds super admins. Never shown as a customer org.
    isSystem: boolean('is_system').notNull().default(false),
    customDomain: text('custom_domain'),
    branding: jsonb('branding').$type<TenantBranding>().notNull().default({}),
    settings: jsonb('settings').$type<TenantSettings>().notNull().default({}),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    uniqueIndex('tenants_slug_uq').on(t.slug),
    uniqueIndex('tenants_custom_domain_uq').on(t.customDomain),
    uniqueIndex('tenants_single_system_uq').on(t.isSystem).where(sql`${t.isSystem}`),
    check('tenants_slug_format', sql`${t.slug} ~ '^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$'`),
  ],
);

// ───────────────────────────── Directory ─────────────────────────────

export const users = pgTable(
  'users',
  {
    id: id(),
    tenantId: tenantId(),
    email: text('email').notNull(),
    emailVerified: boolean('email_verified').notNull().default(false),
    phone: text('phone'), // E.164, for SMS OTP
    phoneVerified: boolean('phone_verified').notNull().default(false),
    username: text('username'),
    givenName: text('given_name'),
    familyName: text('family_name'),
    federationId: text('federation_id'),
    status: userStatus('status').notNull().default('active'),
    attributes: jsonb('attributes').$type<Record<string, unknown>>().notNull().default({}),
    lastLoginAt: timestamp('last_login_at', { withTimezone: true }),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    uniqueIndex('users_tenant_email_uq').on(t.tenantId, sql`lower(${t.email})`),
    uniqueIndex('users_tenant_username_uq').on(t.tenantId, t.username),
    uniqueIndex('users_tenant_federation_id_uq').on(t.tenantId, t.federationId),
  ],
);

export const userCredentials = pgTable('user_credentials', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  passwordHash: text('password_hash').notNull(),
  passwordUpdatedAt: timestamp('password_updated_at', { withTimezone: true }).notNull().defaultNow(),
  failedAttempts: integer('failed_attempts').notNull().default(0),
  lockedUntil: timestamp('locked_until', { withTimezone: true }),
});

export const mfaFactors = pgTable(
  'mfa_factors',
  {
    id: id(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    type: mfaType('type').notNull(),
    label: text('label'),
    secretEnc: text('secret_enc'), // TOTP secret, encrypted with KEK
    credentialId: text('credential_id'), // WebAuthn
    publicKey: text('public_key'), // WebAuthn
    signCount: integer('sign_count'),
    verifiedAt: timestamp('verified_at', { withTimezone: true }),
    lastUsedAt: timestamp('last_used_at', { withTimezone: true }),
    createdAt: createdAt(),
  },
  (t) => [
    index('mfa_factors_user_idx').on(t.userId),
    uniqueIndex('mfa_factors_webauthn_cred_uq').on(t.credentialId),
  ],
);

export const recoveryCodes = pgTable(
  'recovery_codes',
  {
    id: id(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    codeHash: text('code_hash').notNull(),
    usedAt: timestamp('used_at', { withTimezone: true }),
    createdAt: createdAt(),
  },
  (t) => [index('recovery_codes_user_idx').on(t.userId)],
);

/** Single-use, hashed tokens/codes: invites, password resets, email verification, OTP challenges. */
export const actionTokens = pgTable(
  'action_tokens',
  {
    id: id(),
    tenantId: tenantId(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    purpose: actionPurpose('purpose').notNull(),
    tokenHash: text('token_hash').notNull(),
    attempts: integer('attempts').notNull().default(0),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    consumedAt: timestamp('consumed_at', { withTimezone: true }),
    createdAt: createdAt(),
  },
  (t) => [
    uniqueIndex('action_tokens_hash_uq').on(t.tokenHash),
    index('action_tokens_user_purpose_idx').on(t.userId, t.purpose),
  ],
);

/** Org-owned providers (e.g. their own Twilio account for SMS OTP). Config is KEK-encrypted JSON. */
export const tenantIntegrations = pgTable(
  'tenant_integrations',
  {
    id: id(),
    tenantId: tenantId(),
    kind: integrationKind('kind').notNull(),
    configEnc: text('config_enc').notNull(),
    enabled: boolean('enabled').notNull().default(true),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [uniqueIndex('tenant_integrations_kind_uq').on(t.tenantId, t.kind)],
);

export const groups = pgTable(
  'groups',
  {
    id: id(),
    tenantId: tenantId(),
    name: text('name').notNull(),
    description: text('description'),
    createdAt: createdAt(),
  },
  (t) => [uniqueIndex('groups_tenant_name_uq').on(t.tenantId, t.name)],
);

export const groupMembers = pgTable(
  'group_members',
  {
    groupId: uuid('group_id')
      .notNull()
      .references(() => groups.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
  },
  (t) => [primaryKey({ columns: [t.groupId, t.userId] })],
);

// ───────────────────────────── Admin roles ─────────────────────────────

export const platformAdmins = pgTable('platform_admins', {
  userId: uuid('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  createdAt: createdAt(),
});

export const tenantAdmins = pgTable(
  'tenant_admins',
  {
    tenantId: tenantId(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: tenantRole('role').notNull().default('admin'),
    createdAt: createdAt(),
  },
  (t) => [primaryKey({ columns: [t.tenantId, t.userId] })],
);

// ───────────────────────────── Applications ─────────────────────────────

export const applications = pgTable(
  'applications',
  {
    id: id(),
    tenantId: tenantId(),
    name: text('name').notNull(),
    logoUrl: text('logo_url'),
    protocol: appProtocol('protocol').notNull(),
    /** Catalog entry it was created from: 'salesforce', 'oidc-web', 'oidc-spa', 'oidc-native', ... */
    connector: text('connector').notNull().default('oidc-web'),
    /** Connector-specific inputs (e.g. Salesforce My Domain, URL suffix) used to fill in its Quickstart. */
    connectorConfig: jsonb('connector_config').$type<Record<string, string>>().notNull().default({}),
    description: text('description'),
    status: appStatus('status').notNull().default('active'),
    showInPortal: boolean('show_in_portal').notNull().default(true),
    /** Step-up: signing in to this app always needs two-step verification, whatever the org policy. */
    requireMfa: boolean('require_mfa').notNull().default(false),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('applications_tenant_idx').on(t.tenantId)],
);

export const oidcClients = pgTable(
  'oidc_clients',
  {
    appId: uuid('app_id')
      .primaryKey()
      .references(() => applications.id, { onDelete: 'cascade' }),
    tenantId: tenantId(),
    clientId: text('client_id').notNull(),
    /** @deprecated never used; drop in a later migration. */
    clientSecretHash: text('client_secret_hash'),
    /** KEK-encrypted client secret (oidc-provider needs the plaintext to verify it). Null for public PKCE clients. */
    clientSecretEnc: text('client_secret_enc'),
    redirectUris: text('redirect_uris').array().notNull().default(sql`'{}'::text[]`),
    postLogoutRedirectUris: text('post_logout_redirect_uris').array().notNull().default(sql`'{}'::text[]`),
    grantTypes: text('grant_types').array().notNull().default(sql`'{authorization_code,refresh_token}'::text[]`),
    responseTypes: text('response_types').array().notNull().default(sql`'{code}'::text[]`),
    tokenEndpointAuthMethod: text('token_endpoint_auth_method').notNull().default('client_secret_basic'),
    scopes: text('scopes').array().notNull().default(sql`'{openid,email,profile}'::text[]`),
    initiateLoginUri: text('initiate_login_uri'),
    skipConsent: boolean('skip_consent').notNull().default(true),
  },
  (t) => [uniqueIndex('oidc_clients_client_id_uq').on(t.clientId)],
);

export const samlServiceProviders = pgTable(
  'saml_service_providers',
  {
    appId: uuid('app_id')
      .primaryKey()
      .references(() => applications.id, { onDelete: 'cascade' }),
    tenantId: tenantId(),
    spEntityId: text('sp_entity_id').notNull(),
    acsUrl: text('acs_url').notNull(),
    acsBinding: text('acs_binding').notNull().default('urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST'),
    sloUrl: text('slo_url'),
    nameIdFormat: text('name_id_format')
      .notNull()
      .default('urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'),
    nameIdSource: nameIdSource('name_id_source').notNull().default('federation_id'),
    signResponse: boolean('sign_response').notNull().default(true),
    signAssertion: boolean('sign_assertion').notNull().default(true),
    spSigningCert: text('sp_signing_cert'),
    requireSignedRequests: boolean('require_signed_requests').notNull().default(false),
    attributeMappings: jsonb('attribute_mappings').$type<Record<string, string>>().notNull().default({}),
    defaultRelayState: text('default_relay_state'),
  },
  (t) => [uniqueIndex('saml_sp_tenant_entity_uq').on(t.tenantId, t.spEntityId)],
);

export const appAssignments = pgTable(
  'app_assignments',
  {
    id: id(),
    tenantId: tenantId(),
    appId: uuid('app_id')
      .notNull()
      .references(() => applications.id, { onDelete: 'cascade' }),
    userId: uuid('user_id').references(() => users.id, { onDelete: 'cascade' }),
    groupId: uuid('group_id').references(() => groups.id, { onDelete: 'cascade' }),
    createdAt: createdAt(),
  },
  (t) => [
    check('app_assignments_one_target', sql`(${t.userId} is null) <> (${t.groupId} is null)`),
    uniqueIndex('app_assignments_user_uq').on(t.appId, t.userId),
    uniqueIndex('app_assignments_group_uq').on(t.appId, t.groupId),
  ],
);

// ───────────────────────────── Branding assets ─────────────────────────────

/** Small images (org logo, app icons) uploaded by admins. key: 'logo' | 'app:<appId>'. */
export const brandAssets = pgTable(
  'brand_assets',
  {
    id: id(),
    tenantId: tenantId(),
    key: text('key').notNull(),
    mime: text('mime').notNull(),
    dataB64: text('data_b64').notNull(),
    createdAt: createdAt(),
  },
  (t) => [uniqueIndex('brand_assets_tenant_key_uq').on(t.tenantId, t.key)],
);

// ───────────────────────────── Keys ─────────────────────────────

export const signingKeys = pgTable(
  'signing_keys',
  {
    id: id(),
    tenantId: tenantId(),
    kid: text('kid').notNull(),
    use: keyUse('use').notNull(),
    alg: text('alg').notNull().default('RS256'),
    status: keyStatus('status').notNull().default('active'),
    publicJwk: jsonb('public_jwk').$type<Record<string, unknown>>(),
    x509Cert: text('x509_cert'), // PEM, for SAML
    privateKeyEnc: text('private_key_enc').notNull(),
    createdAt: createdAt(),
    rotatedAt: timestamp('rotated_at', { withTimezone: true }),
  },
  (t) => [
    uniqueIndex('signing_keys_kid_uq').on(t.tenantId, t.kid),
    index('signing_keys_tenant_use_idx').on(t.tenantId, t.use, t.status),
  ],
);

// ───────────────────────────── Sessions & protocol state ─────────────────────────────

// Storage adapter for oidc-provider (Session, Grant, AuthorizationCode, RefreshToken, Interaction, ...)
export const oidcPayloads = pgTable(
  'oidc_payloads',
  {
    tenantId: tenantId(),
    model: text('model').notNull(),
    id: text('id').notNull(),
    payload: jsonb('payload').notNull(),
    grantId: text('grant_id'),
    userCode: text('user_code'),
    uid: text('uid'),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    consumedAt: timestamp('consumed_at', { withTimezone: true }),
  },
  (t) => [
    primaryKey({ columns: [t.tenantId, t.model, t.id] }),
    index('oidc_payloads_grant_idx').on(t.tenantId, t.grantId),
    index('oidc_payloads_uid_idx').on(t.tenantId, t.uid),
    index('oidc_payloads_expires_idx').on(t.expiresAt),
  ],
);

export const idpSessions = pgTable(
  'idp_sessions',
  {
    id: text('id').primaryKey(), // random opaque token (stored hashed)
    tenantId: tenantId(),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    amr: text('amr').array().notNull().default(sql`'{pwd}'::text[]`),
    ip: text('ip'),
    userAgent: text('user_agent'),
    createdAt: createdAt(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull().defaultNow(),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  },
  (t) => [index('idp_sessions_user_idx').on(t.userId), index('idp_sessions_expires_idx').on(t.expiresAt)],
);

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: id(),
    tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'cascade' }),
    actorUserId: uuid('actor_user_id'),
    event: text('event').notNull(), // e.g. user.login.success, app.created
    targetType: text('target_type'),
    targetId: text('target_id'),
    ip: text('ip'),
    userAgent: text('user_agent'),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: createdAt(),
  },
  (t) => [index('audit_logs_tenant_time_idx').on(t.tenantId, t.createdAt)],
);
