import { boolean, index, integer, pgTable, text, timestamp } from "drizzle-orm/pg-core";

export const licenses = pgTable("licenses", {
  keyHash: text("key_hash").primaryKey(),
  keyHint: text("key_hint").notNull(),
  hwid: text(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp("expires_at", { withTimezone: true }),
  revoked: boolean().notNull().default(false),
});

export const signingKeys = pgTable("signing_keys", {
  id: text().primaryKey(),
  privateKey: text("private_key").notNull(),
});

export const verificationLimits = pgTable("verification_limits", {
  clientHash: text("client_hash").primaryKey(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  requests: integer().notNull(),
}, (table) => [index("verification_limits_expiry_idx").on(table.expiresAt)]);
