# ssoApp

A multi-tenant Identity Provider (OIDC + SAML 2.0). See [PLAN.md](PLAN.md) for the architecture and roadmap.

## Local setup

```bash
cp .env.example .env        # fill in DATABASE_URL (Supabase session pooler), keys, admin creds
npm install
npm run db:migrate          # applies db/migrations to Supabase
npm run seed                # creates the "platform" system tenant + super admin
npm run dev                 # http://localhost:3000/healthz
```

Generate the secrets:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"  # KEY_ENCRYPTION_KEY
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"     # COOKIE_SECRETS
```

## Schema changes

Edit `src/db/schema.ts`, run `npm run db:generate`, review the new SQL in `db/migrations/`, then run `npm run db:migrate`.
New tables must also get `ENABLE ROW LEVEL SECURITY`. Add that to the generated migration.

## Deploy (Railway)

1. `railway init`, or create a service from this repo in the dashboard.
2. Set the variables from `.env.example`. Set `PUBLIC_URL` to the generated `https://<service>.up.railway.app` domain, and `NODE_ENV=production`.
3. Deploy. `.railway/railway.ts` (Railway IaC) runs migrations before each deploy and health-checks `/healthz`. After editing it, run `railway config plan` then `railway config apply`.
4. Run the seed once: `railway run npm run seed`.
