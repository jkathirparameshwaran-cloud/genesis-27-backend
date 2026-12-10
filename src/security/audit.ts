import crypto from "crypto";
import { createSupabaseAdminClient } from "../db/supabase";
import { isSupabaseConfigured } from "../db/config";

export interface AuditLogInput {
  actorEmail: string;
  actorRole: string;
  action: string;
  targetType: string;
  targetId?: string;
  details?: Record<string, unknown>;
  ipAddress?: string;
}

export interface SecurityEventInput {
  eventType: string;
  severity?: "INFO" | "WARN" | "HIGH" | "CRITICAL";
  actorEmail?: string;
  ipAddress?: string;
  userAgent?: string;
  metadata?: Record<string, unknown>;
}

const memoryAuditLogs: Array<Record<string, unknown>> = [];
const memorySecurityEvents: Array<Record<string, unknown>> = [];
let lastMemoryHash = "GENESIS_ROOT";

export async function recordAdminAuditLog(input: AuditLogInput): Promise<void> {
  const createdAt = new Date().toISOString();
  const payload = JSON.stringify({
    actorEmail: input.actorEmail,
    actorRole: input.actorRole,
    action: input.action,
    targetType: input.targetType,
    targetId: input.targetId ?? null,
    details: input.details ?? {},
    createdAt,
  });

  if (!isSupabaseConfigured()) {
    const entryHash = crypto
      .createHash("sha256")
      .update(`${lastMemoryHash}|${payload}`)
      .digest("hex");
    memoryAuditLogs.unshift({
      id: crypto.randomUUID(),
      actor_email: input.actorEmail,
      actor_role: input.actorRole,
      action: input.action,
      target_type: input.targetType,
      target_id: input.targetId ?? null,
      details: input.details ?? {},
      ip_address: input.ipAddress ?? null,
      prev_hash: lastMemoryHash,
      entry_hash: entryHash,
      created_at: createdAt,
    });
    lastMemoryHash = entryHash;
    if (memoryAuditLogs.length > 500) memoryAuditLogs.pop();
    return;
  }

  try {
    const admin = createSupabaseAdminClient();
    const { data: latest } = await admin
      .from("admin_audit_logs")
      .select("entry_hash")
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    const prevHash = latest?.entry_hash ?? "GENESIS_ROOT";
    const entryHash = crypto
      .createHash("sha256")
      .update(`${prevHash}|${payload}`)
      .digest("hex");

    await admin.from("admin_audit_logs").insert({
      actor_email: input.actorEmail,
      actor_role: input.actorRole,
      action: input.action,
      target_type: input.targetType,
      target_id: input.targetId ?? null,
      details: input.details ?? {},
      ip_address: input.ipAddress ?? null,
      prev_hash: prevHash,
      entry_hash: entryHash,
      created_at: createdAt,
    });
  } catch {
    // Audit logging must never crash the primary request path
  }
}

export async function recordSecurityEvent(
  input: SecurityEventInput
): Promise<void> {
  const createdAt = new Date().toISOString();
  if (!isSupabaseConfigured()) {
    memorySecurityEvents.unshift({
      id: crypto.randomUUID(),
      event_type: input.eventType,
      severity: input.severity ?? "INFO",
      actor_email: input.actorEmail ?? null,
      ip_address: input.ipAddress ?? null,
      user_agent: input.userAgent ?? null,
      metadata: input.metadata ?? {},
      created_at: createdAt,
    });
    if (memorySecurityEvents.length > 500) memorySecurityEvents.pop();
    return;
  }

  try {
    const admin = createSupabaseAdminClient();
    await admin.from("security_events").insert({
      event_type: input.eventType,
      severity: input.severity ?? "INFO",
      actor_email: input.actorEmail ?? null,
      ip_address: input.ipAddress ?? null,
      user_agent: input.userAgent ?? null,
      metadata: input.metadata ?? {},
      created_at: createdAt,
    });
  } catch {
    // Non-blocking telemetry
  }
}

export function getMemoryAuditLogs() {
  return memoryAuditLogs;
}

export function getMemorySecurityEvents() {
  return memorySecurityEvents;
}
