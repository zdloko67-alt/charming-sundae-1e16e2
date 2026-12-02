import { publicKeyBase64, signedVerification } from "./protocol.mjs";
import {
  allowVerification, createLicense, getSigningKey, listLicenses, updateLicense, verificationCode,
} from "./store.mjs";

export const config = { path: "/api/*" };

const adminEmail = process.env.VANIALOCK_ADMIN_EMAIL?.trim().toLowerCase();

function json(data, status = 200) {
  return Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
}

function error(code, status) {
  return json({ ok: false, code }, status);
}

async function readJson(request) {
  if (!request.body) return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let length = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > 16_384) {
        await reader.cancel();
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}

function field(value, maxLength) {
  return typeof value === "string" && value.length <= maxLength ? value.trim() : "";
}

async function authorize(context) {
  if (!adminEmail) return error("admin_not_configured", 503);
  const token = context.cookies.get("nf_jwt");
  if (!token) return error("unauthenticated", 401);

  const endpoint = new URL("/.netlify/identity/user", context.site.url);
  endpoint.protocol = "https:";
  const response = await fetch(endpoint, {
    headers: { Authorization: `Bearer ${token}` },
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (response.status === 401 || response.status === 403) return error("unauthenticated", 401);
  if (!response.ok) return error("identity_unavailable", 503);
  const user = await response.json();
  if (!user.confirmed_at || user.email?.toLowerCase() !== adminEmail) {
    return error("forbidden", 403);
  }
  return null;
}

async function adminRequest(request, context, url) {
  if (request.method !== "GET" && request.headers.get("origin") !== url.origin) {
    return error("forbidden", 403);
  }
  const denial = await authorize(context);
  if (denial) return denial;

  if (url.pathname === "/api/admin/access" && request.method === "GET") return json({ ok: true });
  if (url.pathname === "/api/admin/licenses") {
    if (request.method === "GET") return json({ licenses: await listLicenses() });
    if (request.method === "POST") {
      const days = (await readJson(request))?.days;
      if (!Number.isInteger(days) || days < 1 || days > 3650) return error("invalid_days", 400);
      return json({ key: await createLicense(days) }, 201);
    }
  }
  if (url.pathname === "/api/admin/licenses/action" && request.method === "POST") {
    const data = await readJson(request);
    const key = field(data?.key, 256);
    if (!key || !["revoke", "reset_hwid"].includes(data?.action)) return error("invalid_action", 400);
    if (!await updateLicense(key, data.action)) return error("license_not_found", 404);
    return json({ ok: true });
  }
  return error("not_found", 404);
}

export default async function handleRequest(request, context) {
  const url = new URL(request.url);
  try {
    if (url.pathname.startsWith("/api/admin/")) return await adminRequest(request, context, url);
    if (url.pathname === "/api/public-key" && request.method === "GET") {
      return json({ public_key: publicKeyBase64(await getSigningKey(context)) });
    }
    if (url.pathname === "/api/verify" && request.method === "POST") {
      if (!await allowVerification(context)) return error("rate_limited", 429);
      const data = await readJson(request);
      const key = field(data?.key, 256);
      const hwid = field(data?.hwid, 1024);
      const nonce = field(data?.nonce, 1024);
      if (!key || !hwid || !nonce) return error("missing_fields", 400);
      const signingKey = await getSigningKey(context);
      return json(signedVerification(signingKey, await verificationCode(key, hwid), nonce));
    }
    return error("not_found", 404);
  } catch {
    return url.pathname.startsWith("/api/admin/")
      ? error("service_unavailable", 503)
      : error("server_not_initialized", 503);
  }
}
