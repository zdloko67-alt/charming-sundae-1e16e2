CREATE TABLE "licenses" (
	"key_hash" text PRIMARY KEY,
	"key_hint" text NOT NULL,
	"hwid" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"expires_at" timestamp with time zone,
	"revoked" boolean DEFAULT false NOT NULL
);
--> statement-breakpoint
CREATE TABLE "signing_keys" (
	"id" text PRIMARY KEY,
	"private_key" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "verification_limits" (
	"client_hash" text PRIMARY KEY,
	"expires_at" timestamp with time zone NOT NULL,
	"requests" integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX "verification_limits_expiry_idx" ON "verification_limits" ("expires_at");