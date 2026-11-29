-- Lock every table down. The IdP server connects as the database owner (via the Postgres
-- connection string), which bypasses RLS. Supabase's public API roles (anon / authenticated)
-- get no policies, so the Supabase REST/GraphQL endpoints can't read or write anything.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'tenants','users','user_credentials','mfa_factors','recovery_codes','action_tokens',
    'tenant_integrations','groups','group_members',
    'platform_admins','tenant_admins','applications','oidc_clients','saml_service_providers',
    'app_assignments','signing_keys','oidc_payloads','idp_sessions','audit_logs'
  ] LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
  END LOOP;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON ALL TABLES IN SCHEMA public FROM anon, authenticated;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM anon, authenticated;
  END IF;
END $$;
