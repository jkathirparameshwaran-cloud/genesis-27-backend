import { z } from "zod";
import { isAdminAuthenticated } from "../auth/auth";
import { createSupabaseAdminClient } from "../db/supabase";
import { isSupabaseConfigured } from "../db/config";
import {
  getAllTeamsForAdmin,
  getEventSettings,
  resetParticipantPassword,
  updateEventSettings,
} from "../db/repository";
import { jsonResponse } from "../http/response";
import { verifySameOrigin } from "../security/security";
import {
  getMemoryAuditLogs,
  getMemorySecurityEvents,
  recordAdminAuditLog,
  recordSecurityEvent,
} from "../security/audit";
import {
  buildOtpAuthUri,
  generateBase32Secret,
  verifyTotpCode,
} from "../security/totp";

const userActionSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.enum(["activate", "deactivate", "suspend", "reinstate", "delete"]),
    email: z.string().trim().email(),
    reason: z.string().trim().max(300).optional(),
  }),
  z.object({
    action: z.literal("set_role"),
    email: z.string().trim().email(),
    role: z.enum(["participant", "coordinator", "super_admin"]),
  }),
  z.object({
    action: z.literal("reset_password"),
    email: z.string().trim().email(),
    newPassword: z.string().min(8).max(128),
  }),
]);

const txActionSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("update_refund"),
    paymentId: z.string().uuid(),
    refundStatus: z.enum(["NONE", "REQUESTED", "PROCESSED", "DISPUTED"]),
    refundNotes: z.string().trim().max(500).optional(),
  }),
  z.object({
    action: z.literal("reconcile"),
    paymentId: z.string().uuid(),
    paymentStatus: z.enum(["PENDING", "VERIFIED", "FAILED"]),
  }),
]);

const websiteActionSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("update_website"),
    maintenance_mode: z.boolean().optional(),
    maintenance_message: z.string().trim().min(3).max(300).optional(),
    require_admin_mfa: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("setup_mfa"),
    email: z.string().trim().email(),
  }),
  z.object({
    action: z.literal("verify_mfa"),
    email: z.string().trim().email(),
    token: z.string().trim().length(6),
  }),
]);

export async function handleSuperAdminOverview(
  request: Request
): Promise<Response> {
  if (!(await isAdminAuthenticated(request))) {
    return jsonResponse({ error: "Unauthorized" }, { status: 401 });
  }

  const [teams, settings] = await Promise.all([
    getAllTeamsForAdmin(),
    getEventSettings(),
  ]);

  const allPayments = teams.flatMap((t) =>
    t.payments.map((p) => ({
      ...p,
      team_name: t.team_name,
      leader_email: t.leader_email,
    }))
  );

  // Detect duplicate transaction IDs
  const txnCounts = new Map<string, number>();
  for (const p of allPayments) {
    txnCounts.set(p.transaction_id, (txnCounts.get(p.transaction_id) ?? 0) + 1);
  }
  const duplicateTxnIds = Array.from(txnCounts.entries())
    .filter(([, count]) => count > 1)
    .map(([txn]) => txn);

  let users: Array<Record<string, unknown>> = [];
  let auditLogs: Array<Record<string, unknown>> = getMemoryAuditLogs();
  let securityEvents: Array<Record<string, unknown>> = getMemorySecurityEvents();

  if (isSupabaseConfigured()) {
    const admin = createSupabaseAdminClient();
    const [usersRes, auditRes, secRes] = await Promise.all([
      admin
        .from("user_accounts")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(200),
      admin
        .from("admin_audit_logs")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(100),
      admin
        .from("security_events")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(100),
    ]);

    if (usersRes.data && usersRes.data.length > 0) {
      users = usersRes.data;
    } else {
      // Fallback to teams leader emails if user_accounts hasn't been populated yet
      users = teams.map((t) => ({
        id: t.user_id,
        email: t.leader_email,
        username: t.team_name,
        role: "participant",
        account_status: "ACTIVE",
        created_at: t.created_at,
      }));
    }

    if (auditRes.data) auditLogs = auditRes.data;
    if (secRes.data) securityEvents = secRes.data;
  } else {
    users = teams.map((t) => ({
      id: t.user_id,
      email: t.leader_email,
      username: t.team_name,
      role: "participant",
      account_status: "ACTIVE",
      created_at: t.created_at,
    }));
  }

  const mem = process.memoryUsage();
  const systemHealth = {
    status: "OK",
    uptimeSeconds: Math.round(process.uptime()),
    memoryRssMb: Math.round(mem.rss / 1024 / 1024),
    heapUsedMb: Math.round(mem.heapUsed / 1024 / 1024),
    nodeVersion: process.version,
    supabaseConfigured: isSupabaseConfigured(),
    timestamp: new Date().toISOString(),
  };

  return jsonResponse({
    users,
    transactions: allPayments,
    duplicateTxnIds,
    auditLogs,
    securityEvents,
    settings,
    systemHealth,
  });
}

export async function handleSuperAdminUsers(
  request: Request
): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden" }, { status: 403 });
  }
  if (!(await isAdminAuthenticated(request))) {
    return jsonResponse({ error: "Unauthorized" }, { status: 401 });
  }

  const body = await request.json().catch(() => null);
  const parsed = userActionSchema.safeParse(body);
  if (!parsed.success) {
    return jsonResponse(
      { error: parsed.error.issues[0]?.message ?? "Invalid user action payload." },
      { status: 400 }
    );
  }

  const input = parsed.data;
  if (input.action === "reset_password") {
    const result = await resetParticipantPassword(input.email, input.newPassword);
    await recordAdminAuditLog({
      actorEmail: "super_admin",
      actorRole: "super_admin",
      action: "USER_PASSWORD_RESET",
      targetType: "user",
      targetId: input.email,
    });
    return jsonResponse({ ok: true, result });
  }

  if (isSupabaseConfigured()) {
    const admin = createSupabaseAdminClient();
    if (input.action === "set_role") {
      await admin
        .from("user_accounts")
        .update({ role: input.role, updated_at: new Date().toISOString() })
        .eq("email", input.email.toLowerCase());
    } else {
      const statusMap = {
        activate: "ACTIVE",
        reinstate: "ACTIVE",
        deactivate: "DEACTIVATED",
        suspend: "SUSPENDED",
        delete: "DELETED",
      } as const;
      await admin
        .from("user_accounts")
        .update({
          account_status: statusMap[input.action],
          updated_at: new Date().toISOString(),
        })
        .eq("email", input.email.toLowerCase());
    }
  }

  await Promise.all([
    recordAdminAuditLog({
      actorEmail: "super_admin",
      actorRole: "super_admin",
      action: `USER_${input.action.toUpperCase()}`,
      targetType: "user",
      targetId: input.email,
      details: "reason" in input && input.reason ? { reason: input.reason } : {},
    }),
    recordSecurityEvent({
      eventType: `ADMIN_USER_${input.action.toUpperCase()}`,
      severity: input.action === "delete" || input.action === "suspend" ? "WARN" : "INFO",
      actorEmail: input.email,
    }),
  ]);

  return jsonResponse({ ok: true });
}

export async function handleSuperAdminTransactions(
  request: Request
): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden" }, { status: 403 });
  }
  if (!(await isAdminAuthenticated(request))) {
    return jsonResponse({ error: "Unauthorized" }, { status: 401 });
  }

  const body = await request.json().catch(() => null);
  const parsed = txActionSchema.safeParse(body);
  if (!parsed.success) {
    return jsonResponse(
      { error: parsed.error.issues[0]?.message ?? "Invalid transaction payload." },
      { status: 400 }
    );
  }

  const input = parsed.data;
  if (isSupabaseConfigured()) {
    const admin = createSupabaseAdminClient();
    if (input.action === "update_refund") {
      await admin
        .from("round2_payments")
        .update({
          refund_status: input.refundStatus,
          refund_notes: input.refundNotes ?? null,
        })
        .eq("id", input.paymentId);
    } else {
      await admin
        .from("round2_payments")
        .update({ payment_status: input.paymentStatus })
        .eq("id", input.paymentId);
    }
  }

  await recordAdminAuditLog({
    actorEmail: "super_admin",
    actorRole: "super_admin",
    action: `TX_${input.action.toUpperCase()}`,
    targetType: "payment",
    targetId: input.paymentId,
    details: input,
  });

  return jsonResponse({ ok: true });
}

export async function handleSuperAdminWebsite(
  request: Request
): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden" }, { status: 403 });
  }
  if (!(await isAdminAuthenticated(request))) {
    return jsonResponse({ error: "Unauthorized" }, { status: 401 });
  }

  const body = await request.json().catch(() => null);
  const parsed = websiteActionSchema.safeParse(body);
  if (!parsed.success) {
    return jsonResponse(
      { error: parsed.error.issues[0]?.message ?? "Invalid website action payload." },
      { status: 400 }
    );
  }

  const input = parsed.data;
  if (input.action === "setup_mfa") {
    const secret = generateBase32Secret();
    const otpauthUri = buildOtpAuthUri(input.email, secret);
    if (isSupabaseConfigured()) {
      const admin = createSupabaseAdminClient();
      await admin.from("admin_accounts").upsert(
        {
          email: input.email.toLowerCase(),
          display_name: input.email.split("@")[0],
          role: "super_admin",
          mfa_secret_enc: secret,
          mfa_enabled: false,
        },
        { onConflict: "email" }
      );
    }
    await recordAdminAuditLog({
      actorEmail: input.email,
      actorRole: "super_admin",
      action: "ADMIN_MFA_SETUP_INITIATED",
      targetType: "admin",
      targetId: input.email,
    });
    return jsonResponse({ ok: true, secret, otpauthUri });
  }

  if (input.action === "verify_mfa") {
    let secret = "";
    if (isSupabaseConfigured()) {
      const admin = createSupabaseAdminClient();
      const { data } = await admin
        .from("admin_accounts")
        .select("mfa_secret_enc")
        .eq("email", input.email.toLowerCase())
        .maybeSingle();
      secret = data?.mfa_secret_enc ?? "";
    }
    if (!secret || !verifyTotpCode(secret, input.token)) {
      return jsonResponse({ error: "Invalid 6-digit MFA token." }, { status: 400 });
    }
    if (isSupabaseConfigured()) {
      const admin = createSupabaseAdminClient();
      await admin
        .from("admin_accounts")
        .update({ mfa_enabled: true })
        .eq("email", input.email.toLowerCase());
    }
    await recordAdminAuditLog({
      actorEmail: input.email,
      actorRole: "super_admin",
      action: "ADMIN_MFA_ENABLED",
      targetType: "admin",
      targetId: input.email,
    });
    return jsonResponse({ ok: true, mfaEnabled: true });
  }

  const updated = await updateEventSettings({
    ...(typeof input.maintenance_mode === "boolean"
      ? { maintenance_mode: input.maintenance_mode }
      : {}),
    ...(input.maintenance_message
      ? { maintenance_message: input.maintenance_message }
      : {}),
    ...(typeof input.require_admin_mfa === "boolean"
      ? { require_admin_mfa: input.require_admin_mfa }
      : {}),
  } as Parameters<typeof updateEventSettings>[0]);

  await recordAdminAuditLog({
    actorEmail: "super_admin",
    actorRole: "super_admin",
    action: "WEBSITE_SECURITY_SETTINGS_UPDATED",
    targetType: "settings",
    details: input,
  });

  return jsonResponse({ ok: true, settings: updated });
}
