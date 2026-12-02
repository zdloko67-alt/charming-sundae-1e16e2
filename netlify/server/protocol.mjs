import { createHash, createPublicKey, sign } from "node:crypto";

export function hash(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function publicKeyBase64(privateKey) {
  const { x: publicCoordinate } = createPublicKey(privateKey).export({ format: "jwk" });
  return Buffer.from(publicCoordinate, "base64url").toString("base64");
}

export function signedVerification(privateKey, code, nonce) {
  const message = { code, nonce, ok: code === "valid" };
  const canonical = JSON.stringify(message).replace(/[\x7f-\uffff]/g, (character) =>
    `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
  return { ...message, signature: sign(null, Buffer.from(canonical), privateKey).toString("base64") };
}
