ALTER TABLE "applications" ADD COLUMN "connector" text DEFAULT 'oidc-web' NOT NULL;--> statement-breakpoint
ALTER TABLE "applications" ADD COLUMN "connector_config" jsonb DEFAULT '{}'::jsonb NOT NULL;--> statement-breakpoint
ALTER TABLE "applications" ADD COLUMN "description" text;