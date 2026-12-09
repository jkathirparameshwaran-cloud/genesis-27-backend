// Edge/Node-compatible HMAC-SHA256 signing, verification, and revocation store

export type TokenPurpose = "participant_session" | "admin_session" | "magiclink";

declare global {
  var __genesis27EphemeralSecret: string | undefined;
  var __genesis27RevokedJtis: Map<string, number> | undefined;
  var __genesis27UsedMagicJtis: Map<string, number> | undefined;
}

function getSecretOrNull(): string | null {
  const configured =
    process.env.SESSION_SECRET?.trim() || process.env.ADMIN_SECRET?.trim();
  if (configured && configured.length >= 16) {
    return configured;
  }

  // Never allow a static fallback secret in production — fail closed!
  if (process.env.NODE_ENV === "production") {
    return null;
  }

  if (!globalThis.__genesis27EphemeralSecret) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    globalThis.__genesis27EphemeralSecret = Array.from(bytes, (b) =>
      b.toString(16).padStart(2, "0")
    ).join("");
  }
  return globalThis.__genesis27EphemeralSecret;
}

function getRevokedStore(): Map<string, number> {
  if (!globalThis.__genesis27RevokedJtis) {
    globalThis.__genesis27RevokedJtis = new Map<string, number>();
  }
  return globalThis.__genesis27RevokedJtis;
}

function getUsedMagicStore(): Map<string, number> {
  if (!globalThis.__genesis27UsedMagicJtis) {
    globalThis.__genesis27UsedMagicJtis = new Map<string, number>();
  }
  return globalThis.__genesis27UsedMagicJtis;
}

function pruneMap(map: Map<string, number>, nowSec: number) {
  if (map.size < 5000) return;
  for (const [k, exp] of map.entries()) {
    if (exp < nowSec) map.delete(k);
  }
}

export function revokeTokenJti(jti: string | undefined, exp: number): void {
  if (!jti) return;
  const nowSec = Math.floor(Date.now() / 1000);
  const store = getRevokedStore();
  pruneMap(store, nowSec);
  store.set(jti, exp);
}

export function isTokenRevoked(jti: string | undefined): boolean {
  if (!jti) return true;
  const store = getRevokedStore();
  const exp = store.get(jti);
  if (!exp) return false;
  if (exp < Math.floor(Date.now() / 1000)) {
    store.delete(jti);
    return false;
  }
  return true;
}

export function consumeMagicJti(jti: string | undefined, exp: number): boolean {
  if (!jti) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  const store = getUsedMagicStore();
  pruneMap(store, nowSec);
  if (store.has(jti)) {
    return false;
  }
  store.set(jti, exp);
  return true;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str: string): Uint8Array {
  const padded =
    str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  const enc = new TextEncoder();
  return crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

function randomJti(): string {
  if (typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function signToken<T extends Record<string, unknown>>(
  payload: T,
  purpose: TokenPurpose,
  expiresInSeconds = 60 * 60 * 24
): Promise<string> {
  const secret = getSecretOrNull();
  if (!secret) {
    throw new Error("Server signing secret is not configured.");
  }

  const now = Math.floor(Date.now() / 1000);
  const data = {
    ...payload,
    purpose,
    jti: randomJti(),
    iat: now,
    exp: now + expiresInSeconds,
  };
  const encodedPayload = toBase64Url(
    new TextEncoder().encode(JSON.stringify(data))
  );
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(encodedPayload)
  );
  return `${encodedPayload}.${toBase64Url(new Uint8Array(sig))}`;
}

export type VerifiedTokenPayload<T> = T & {
  purpose: TokenPurpose;
  jti: string;
  iat: number;
  exp: number;
};

export async function verifyToken<T extends Record<string, unknown>>(
  token: string | undefined | null,
  expectedPurpose?: TokenPurpose
): Promise<VerifiedTokenPayload<T> | null> {
  const secret = getSecretOrNull();
  if (!secret) return null;
  if (!token || !token.includes(".")) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encodedPayload, encodedSig] = parts;

  try {
    const key = await importHmacKey(secret);
    const sigBytes = fromBase64Url(encodedSig);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes.buffer as ArrayBuffer,
      new TextEncoder().encode(encodedPayload)
    );
    if (!valid) return null;

    const payloadJson = new TextDecoder().decode(fromBase64Url(encodedPayload));
    const payload = JSON.parse(payloadJson) as VerifiedTokenPayload<T>;
    const now = Math.floor(Date.now() / 1000);

    if (!payload.exp || payload.exp < now) {
      return null;
    }
    if (expectedPurpose && payload.purpose !== expectedPurpose) {
      return null;
    }
    if (!payload.jti || isTokenRevoked(payload.jti)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}
