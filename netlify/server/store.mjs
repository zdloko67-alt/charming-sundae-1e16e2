import { createPrivateKey, generateKeyPairSync, randomBytes, randomInt } from "node:crypto";
import { and, desc, eq, gt, isNull, lte, or, sql } from "drizzle-orm";
import { getDb } from "../../db/index.ts";
import { licenses, signingKeys, verificationLimits } from "../../db/schema.ts";
import { hash } from "./protocol.mjs";

export function listLicenses() {
  return getDb().select({
    keyHint: licenses.keyHint,
    hwid: licenses.hwid,
    createdAt: licenses.createdAt,
    expiresAt: licenses.expiresAt,
    revoked: licenses.revoked,
  }).from(licenses).orderBy(desc(licenses.createdAt));
}

export async function createLicense(days) {
  const key = `VANIA-${randomBytes(24).toString("base64url").replace(/[-_]/g, "")}`;
  await getDb().insert(licenses).values({
    keyHash: hash(key),
    keyHint: `${key.slice(0, 10)}…${key.slice(-4)}`,
    expiresAt: new Date(Date.now() + days * 86_400_000),
  });
  return key;
}

export async function updateLicense(key, action) {
  const changes = action === "revoke" ? { revoked: true } : { hwid: null };
  const [updated] = await getDb().update(licenses).set(changes)
    .where(eq(licenses.keyHash, hash(key))).returning({ keyHash: licenses.keyHash });
  return Boolean(updated);
}

export async function verificationCode(key, hwid) {
  const db = getDb();
  const licenseKey = eq(licenses.keyHash, hash(key));
  const [bound] = await db.update(licenses).set({ hwid }).where(and(
    licenseKey,
    isNull(licenses.hwid),
    eq(licenses.revoked, false),
    or(isNull(licenses.expiresAt), gt(licenses.expiresAt, sql`now()`)),
  )).returning({ keyHash: licenses.keyHash });
  if (bound) return "valid";

  const [license] = await db.select({
    hwid: licenses.hwid, revoked: licenses.revoked, expiresAt: licenses.expiresAt,
  }).from(licenses).where(licenseKey);
  if (!license) return "invalid_license";
  if (license.revoked) return "revoked";
  if (license.expiresAt && license.expiresAt.getTime() <= Date.now()) return "expired";
  return license.hwid === hwid ? "valid" : "hwid_mismatch";
}

export async function allowVerification(context) {
  const db = getDb();
  const clientHash = hash(context.ip || "unknown");
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 60_000);
  const expired = lte(verificationLimits.expiresAt, now);
  const [counter] = await db.insert(verificationLimits).values({ clientHash, expiresAt, requests: 1 })
    .onConflictDoUpdate({
      target: verificationLimits.clientHash,
      set: {
        expiresAt: sql`case when ${expired} then excluded.expires_at else ${verificationLimits.expiresAt} end`,
        requests: sql`case when ${expired} then 1 else ${verificationLimits.requests} + 1 end`,
      },
      setWhere: or(expired, sql`${verificationLimits.requests} < 30`),
    }).returning({ requests: verificationLimits.requests });
  if (counter && context.waitUntil && randomInt(100) === 0) {
    const cutoff = new Date(now.getTime() - 60 * 60_000);
    context.waitUntil(db.delete(verificationLimits).where(lte(verificationLimits.expiresAt, cutoff))
      .execute().catch(() => {}));
  }
  return Boolean(counter);
}

async function readOrCreateSigningKey(id) {
  const db = getDb();
  const find = () => db.select({ privateKey: signingKeys.privateKey })
    .from(signingKeys).where(eq(signingKeys.id, id));
  let [stored] = await find();
  if (!stored) {
    const { privateKey } = generateKeyPairSync("ed25519");
    const encoded = privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
    const [saved] = await db.insert(signingKeys).values({ id, privateKey: encoded })
      .onConflictDoNothing().returning({ privateKey: signingKeys.privateKey });
    if (saved) return privateKey;
    [stored] = await find();
  }
  return createPrivateKey({ key: Buffer.from(stored.privateKey, "base64"), type: "pkcs8", format: "der" });
}

const cachedSigningKeys = new Map();

export function getSigningKey(context) {
  const id = context.deploy?.context === "production" ? "ed25519" : "ed25519-preview";
  if (!cachedSigningKeys.has(id)) {
    cachedSigningKeys.set(id, readOrCreateSigningKey(id).catch((error) => {
      cachedSigningKeys.delete(id);
      throw error;
    }));
  }
  return cachedSigningKeys.get(id);
}
