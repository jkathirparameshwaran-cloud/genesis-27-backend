import crypto from "crypto";
import { z } from "zod";
import { getCurrentUser } from "../auth/auth";
import { createSupabaseAdminClient } from "../db/supabase";
import { isSupabaseConfigured } from "../db/config";
import { jsonResponse } from "../http/response";
import { verifySameOrigin } from "../security/security";

const registerKeySchema = z.object({
  device_id: z.string().trim().min(4).max(128),
  ecdh_public_jwk: z.record(z.string(), z.unknown()),
  ecdsa_public_jwk: z.record(z.string(), z.unknown()),
  key_fingerprint: z.string().trim().min(16).max(128),
});

const sendMessageSchema = z.object({
  sender_device_id: z.string().trim().min(4).max(128),
  recipient_email: z.string().trim().email(),
  recipient_device_id: z.string().trim().min(4).max(128),
  ciphertext_b64: z.string().min(8).max(500_000),
  iv_b64: z.string().min(8).max(128),
  sender_signature_b64: z.string().min(16).max(1024),
  sender_ecdh_public_jwk: z.record(z.string(), z.unknown()),
  message_nonce: z.string().trim().min(12).max(128),
  attachment_meta: z.record(z.string(), z.unknown()).optional(),
});

// In-memory fallback for local/test mode when Supabase is not configured
const memoryDeviceKeys = new Map<string, Record<string, unknown>>();
const memoryMessages: Array<Record<string, unknown>> = [];
const memoryNonces = new Set<string>();

export async function handleE2eeKeys(
  request: Request
): Promise<Response> {
  const user = await getCurrentUser(request);
  if (!user) {
    return jsonResponse({ error: "Unauthorized" }, { status: 401 });
  }

  if (request.method === "GET") {
    const url = new URL(request.url);
    const targetEmail = (url.searchParams.get("email") ?? user.email)
      .trim()
      .toLowerCase();

    if (!isSupabaseConfigured()) {
      const keys = Array.from(memoryDeviceKeys.values()).filter(
        (k) => k.user_email === targetEmail && !k.is_revoked
      );
      return jsonResponse({ keys });
    }

    const admin = createSupabaseAdminClient();
    const { data, error } = await admin
      .schema("e2ee_comm")
      .from("device_keys")
      .select("id, user_email, device_id, ecdh_public_jwk, ecdsa_public_jwk, key_fingerprint, created_at")
      .eq("user_email", targetEmail)
      .eq("is_revoked", false);

    if (error) {
      return jsonResponse({ error: "Failed to fetch device public keys." }, { status: 500 });
    }
    return jsonResponse({ keys: data ?? [] });
  }

  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden" }, { status: 403 });
  }

  const body = await request.json().catch(() => null);
  const parsed = registerKeySchema.safeParse(body);
  if (!parsed.success) {
    return jsonResponse(
      { error: parsed.error.issues[0]?.message ?? "Invalid public key payload." },
      { status: 400 }
    );
  }

  const { device_id, ecdh_public_jwk, ecdsa_public_jwk, key_fingerprint } =
    parsed.data;

  // Reject any accidental private key material ("d" parameter in JWK)
  if ("d" in ecdh_public_jwk || "d" in ecdsa_public_jwk) {
    return jsonResponse(
      { error: "Private keys must never be transmitted to the server." },
      { status: 400 }
    );
  }

  const userEmail = user.email.toLowerCase();

  if (!isSupabaseConfigured()) {
    const record = {
      id: crypto.randomUUID(),
      user_email: userEmail,
      device_id,
      ecdh_public_jwk,
      ecdsa_public_jwk,
      key_fingerprint,
      is_revoked: false,
      created_at: new Date().toISOString(),
    };
    memoryDeviceKeys.set(`${userEmail}:${device_id}`, record);
    return jsonResponse({ key: record }, { status: 201 });
  }

  const admin = createSupabaseAdminClient();
  const { data, error } = await admin
    .schema("e2ee_comm")
    .from("device_keys")
    .upsert(
      {
        user_email: userEmail,
        device_id,
        ecdh_public_jwk,
        ecdsa_public_jwk,
        key_fingerprint,
        is_revoked: false,
      },
      { onConflict: "user_email,device_id" }
    )
    .select("id, user_email, device_id, ecdh_public_jwk, ecdsa_public_jwk, key_fingerprint, created_at")
    .single();

  if (error) {
    return jsonResponse({ error: "Failed to store public key." }, { status: 500 });
  }
  return jsonResponse({ key: data }, { status: 201 });
}

export async function handleE2eeMessages(
  request: Request
): Promise<Response> {
  const user = await getCurrentUser(request);
  if (!user) {
    return jsonResponse({ error: "Unauthorized" }, { status: 401 });
  }
  const userEmail = user.email.toLowerCase();

  if (request.method === "GET") {
    if (!isSupabaseConfigured()) {
      const msgs = memoryMessages.filter(
        (m) => m.sender_email === userEmail || m.recipient_email === userEmail
      );
      return jsonResponse({ messages: msgs });
    }

    const admin = createSupabaseAdminClient();
    const { data, error } = await admin
      .schema("e2ee_comm")
      .from("encrypted_messages")
      .select("*")
      .or(`sender_email.eq.${userEmail},recipient_email.eq.${userEmail}`)
      .order("created_at", { ascending: false })
      .limit(100);

    if (error) {
      return jsonResponse({ error: "Failed to fetch encrypted messages." }, { status: 500 });
    }
    return jsonResponse({ messages: data ?? [] });
  }

  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden" }, { status: 403 });
  }

  const body = await request.json().catch(() => null);
  const parsed = sendMessageSchema.safeParse(body);
  if (!parsed.success) {
    return jsonResponse(
      { error: parsed.error.issues[0]?.message ?? "Invalid encrypted message payload." },
      { status: 400 }
    );
  }

  const payload = parsed.data;
  if ("d" in payload.sender_ecdh_public_jwk) {
    return jsonResponse(
      { error: "Private keys must never be transmitted to the server." },
      { status: 400 }
    );
  }

  const nonceKey = `${userEmail}:${payload.message_nonce}`;

  if (!isSupabaseConfigured()) {
    if (memoryNonces.has(nonceKey)) {
      return jsonResponse({ error: "Replay detected: duplicate message_nonce." }, { status: 409 });
    }
    memoryNonces.add(nonceKey);
    const msg = {
      id: crypto.randomUUID(),
      sender_email: userEmail,
      ...payload,
      recipient_email: payload.recipient_email.toLowerCase(),
      created_at: new Date().toISOString(),
    };
    memoryMessages.unshift(msg);
    return jsonResponse({ message: msg }, { status: 201 });
  }

  const admin = createSupabaseAdminClient();
  const { data, error } = await admin
    .schema("e2ee_comm")
    .from("encrypted_messages")
    .insert({
      sender_email: userEmail,
      sender_device_id: payload.sender_device_id,
      recipient_email: payload.recipient_email.toLowerCase(),
      recipient_device_id: payload.recipient_device_id,
      ciphertext_b64: payload.ciphertext_b64,
      iv_b64: payload.iv_b64,
      sender_signature_b64: payload.sender_signature_b64,
      sender_ecdh_public_jwk: payload.sender_ecdh_public_jwk,
      message_nonce: payload.message_nonce,
      attachment_meta: payload.attachment_meta ?? null,
    })
    .select("*")
    .single();

  if (error) {
    if (error.code === "23505") {
      return jsonResponse({ error: "Replay detected: duplicate message_nonce." }, { status: 409 });
    }
    return jsonResponse({ error: "Failed to store encrypted message." }, { status: 500 });
  }

  return jsonResponse({ message: data }, { status: 201 });
}
