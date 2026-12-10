import crypto from "node:crypto";
import type { PendingCookie } from "../http/response";
import { sanitizeUploadFilename } from "../security/file-validation";
import { isUuid, normalizeEmail } from "../security/security";
import type {
  EventSettings,
  PaymentStatus,
  QueryRecord,
  QueryStatus,
  Round2PaymentRecord,
  RoundStatus,
  TeamRecord,
  TeamWithDetails,
  TeammateRecord,
} from "../types/genesis";
import { isSupabaseAdminConfigured, isSupabaseConfigured } from "./config";
import {
  hashPassword,
  readLocalDb,
  readLocalPptx,
  saveLocalPptx,
  writeLocalDb,
} from "./local-store";
import { createSupabaseAdminClient, createSupabaseRequestClient } from "./supabase";

export class AppError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

function defaultEventSettings(): EventSettings {
  return {
    round2_fee_inr: Number(
      process.env.ROUND2_FEE || process.env.NEXT_PUBLIC_ROUND2_FEE || 200
    ),
    upi_id:
      process.env.UPI_ID ||
      process.env.NEXT_PUBLIC_UPI_ID ||
      "genesis27.rotaract@okicici",
    upi_payee_name:
      process.env.UPI_PAYEE_NAME ||
      process.env.NEXT_PUBLIC_UPI_PAYEE_NAME ||
      "Rotaract Club of SRM Easwari",
    prize_pool_status: "Yet to be Announced",
    prize_pool_badge: "Revealing Soon — Stay Tuned",
    registration_open: true,
  };
}

function describeSupabaseKeyKind(key: string | undefined): string {
  if (!key) return "missing";
  if (key.startsWith("sb_secret_")) return "sb_secret";
  if (key.startsWith("sb_publishable_")) return "sb_publishable";
  const parts = key.split(".");
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(
        Buffer.from(parts[1], "base64url").toString("utf8")
      ) as { role?: string };
      return `jwt:${payload.role ?? "unknown"}`;
    } catch {
      return "jwt:unparseable";
    }
  }
  return "other";
}

export async function getEventSettings(
  request?: Request,
  pendingCookies: PendingCookie[] = []
): Promise<EventSettings> {
  if (!isSupabaseConfigured()) {
    return readLocalDb().event_settings;
  }

  try {
    const supabase = isSupabaseAdminConfigured()
      ? createSupabaseAdminClient()
      : request
        ? createSupabaseRequestClient(request, pendingCookies)
        : null;
    if (!supabase) return defaultEventSettings();

    const { data, error } = await supabase
      .from("event_settings")
      .select("key, value");
    if (error || !data) return defaultEventSettings();

    const base = defaultEventSettings();
    const map = new Map<string, unknown>(data.map((row) => [row.key, row.value]));
    return {
      round2_fee_inr: Number(map.get("round2_fee_inr") ?? base.round2_fee_inr),
      upi_id: String(map.get("upi_id") ?? base.upi_id),
      upi_payee_name: String(map.get("upi_payee_name") ?? base.upi_payee_name),
      prize_pool_status: String(
        map.get("prize_pool_status") ?? base.prize_pool_status
      ),
      prize_pool_badge: String(
        map.get("prize_pool_badge") ?? base.prize_pool_badge
      ),
      registration_open: Boolean(
        map.get("registration_open") ?? base.registration_open
      ),
    };
  } catch {
    return defaultEventSettings();
  }
}

export async function updateEventSettings(
  updates: Partial<EventSettings>
): Promise<EventSettings> {
  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    db.event_settings = {
      ...db.event_settings,
      ...updates,
    };
    writeLocalDb(db);
    return db.event_settings;
  }

  const admin = createSupabaseAdminClient();
  const entries = Object.entries(updates).map(([key, value]) => ({
    key,
    value,
    updated_at: new Date().toISOString(),
  }));

  if (entries.length > 0) {
    const { error } = await admin.from("event_settings").upsert(entries);
    if (error) throw new AppError("Failed to update event settings.", 500);
  }
  return getEventSettings();
}

export async function getTeamForUser(
  userId: string,
  email: string,
  request?: Request,
  pendingCookies: PendingCookie[] = []
): Promise<TeamWithDetails | null> {
  const normalizedEmail = normalizeEmail(email);

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const team = db.teams.find(
      (t) =>
        t.user_id === userId ||
        normalizeEmail(t.leader_email) === normalizedEmail
    );
    if (!team) return null;
    const teammates = db.teammates.filter((m) => m.team_id === team.id);
    const payments = db.round2_payments
      .filter((p) => p.team_id === team.id)
      .sort((a, b) => b.paid_at.localeCompare(a.paid_at));
    return { ...team, teammates, payments };
  }

  const supabase = isSupabaseAdminConfigured()
    ? createSupabaseAdminClient()
    : request
      ? createSupabaseRequestClient(request, pendingCookies)
      : null;

  if (!supabase) return null;

  let team: TeamRecord | null = null;
  if (isUuid(userId)) {
    const { data } = await supabase
      .from("teams")
      .select("*")
      .eq("user_id", userId)
      .maybeSingle();
    team = (data as TeamRecord | null) ?? null;
  }

  if (!team && normalizedEmail) {
    const { data } = await supabase
      .from("teams")
      .select("*")
      .eq("leader_email", normalizedEmail)
      .maybeSingle();
    team = (data as TeamRecord | null) ?? null;
  }

  if (!team) return null;

  const [{ data: teammates }, { data: payments }] = await Promise.all([
    supabase
      .from("teammates")
      .select("*")
      .eq("team_id", team.id)
      .order("is_leader", { ascending: false }),
    supabase
      .from("round2_payments")
      .select("*")
      .eq("team_id", team.id)
      .order("paid_at", { ascending: false }),
  ]);

  return {
    ...team,
    teammates: (teammates as TeammateRecord[]) ?? [],
    payments: (payments as Round2PaymentRecord[]) ?? [],
  };
}

export interface CreateTeamPayload {
  userId: string;
  leaderEmail: string;
  team_name: string;
  selected_theme: string;
  project_title: string;
  abstract: string;
  pptxFile: {
    name: string;
    buffer: Buffer;
    mimeType: string;
  };
  leader: {
    full_name: string;
    email: string;
    phone: string;
    college_name: string;
    department_year: string;
  };
  teammates: Array<{
    full_name: string;
    email: string;
    phone: string;
    college_name: string;
  }>;
}

export async function createTeamWithSubmission(
  payload: CreateTeamPayload
): Promise<TeamWithDetails> {
  const sanitizedFileName = sanitizeUploadFilename(payload.pptxFile.name);
  const normalizedLeaderEmail = normalizeEmail(payload.leaderEmail);
  const trimmedTeamName = payload.team_name.trim();

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    if (!db.event_settings.registration_open) {
      throw new AppError("Team registrations are currently closed.", 403);
    }

    const existingForUser = db.teams.find(
      (t) =>
        t.user_id === payload.userId ||
        normalizeEmail(t.leader_email) === normalizedLeaderEmail
    );
    if (existingForUser) {
      throw new AppError(
        "Your account has already registered a team. View your status on the Dashboard.",
        409
      );
    }

    const duplicateName = db.teams.find(
      (t) => t.team_name.trim().toLowerCase() === trimmedTeamName.toLowerCase()
    );
    if (duplicateName) {
      throw new AppError(
        `Team name "${trimmedTeamName}" is already taken. Please choose another name.`,
        409
      );
    }

    const storageKey = saveLocalPptx(
      payload.userId,
      sanitizedFileName,
      payload.pptxFile.buffer
    );

    const now = new Date().toISOString();
    const teamId = crypto.randomUUID();
    const team: TeamRecord = {
      id: teamId,
      user_id: payload.userId,
      team_name: trimmedTeamName,
      leader_email: normalizedLeaderEmail,
      selected_theme: payload.selected_theme,
      project_title: payload.project_title.trim(),
      abstract: payload.abstract.trim(),
      pptx_url: storageKey,
      pptx_filename: sanitizedFileName,
      round_status: "ROUND_1_SUBMITTED",
      is_paid: false,
      created_at: now,
    };

    const teammates: TeammateRecord[] = [
      {
        id: crypto.randomUUID(),
        team_id: teamId,
        full_name: payload.leader.full_name.trim(),
        email: normalizedLeaderEmail,
        phone: payload.leader.phone.trim(),
        college_name: payload.leader.college_name.trim(),
        department_year: payload.leader.department_year.trim(),
        is_leader: true,
        created_at: now,
      },
      ...payload.teammates.slice(0, 3).map((m) => ({
        id: crypto.randomUUID(),
        team_id: teamId,
        full_name: m.full_name.trim(),
        email: normalizeEmail(m.email),
        phone: m.phone.trim(),
        college_name: m.college_name.trim(),
        department_year: null,
        is_leader: false,
        created_at: now,
      })),
    ];

    db.teams.push(team);
    db.teammates.push(...teammates);
    writeLocalDb(db);

    return { ...team, teammates, payments: [] };
  }

  const admin = createSupabaseAdminClient();
  const settings = await getEventSettings();
  if (!settings.registration_open) {
    throw new AppError("Team registrations are currently closed.", 403);
  }

  const [{ data: existingByUser }, { data: existingByEmail }] =
    await Promise.all([
      admin.from("teams").select("id").eq("user_id", payload.userId).maybeSingle(),
      admin
        .from("teams")
        .select("id")
        .eq("leader_email", normalizedLeaderEmail)
        .maybeSingle(),
    ]);

  if (existingByUser || existingByEmail) {
    throw new AppError(
      "Your account has already registered a team. View your status on the Dashboard.",
      409
    );
  }

  const { data: dupName } = await admin
    .from("teams")
    .select("id")
    .ilike("team_name", trimmedTeamName)
    .maybeSingle();

  if (dupName) {
    throw new AppError(
      `Team name "${trimmedTeamName}" is already taken. Please choose another name.`,
      409
    );
  }

  const safeUserFolder = payload.userId.replace(/[^a-zA-Z0-9_-]/g, "");
  const storagePath = `${safeUserFolder}/${Date.now()}-${sanitizedFileName}`;
  const { error: uploadError } = await admin.storage
    .from("pptx-submissions")
    .upload(storagePath, payload.pptxFile.buffer, {
      contentType: payload.pptxFile.mimeType,
      upsert: false,
    });

  if (uploadError) {
    console.error("[createTeamWithSubmission] storage upload error:", uploadError);
    throw new AppError(
      `PPTX upload failed (${uploadError.message ?? "storage error"}). Please try again.`,
      500
    );
  }

  let effectiveUserId = payload.userId;
  let { data: createdTeam, error: teamError } = await admin
    .from("teams")
    .insert({
      user_id: effectiveUserId,
      team_name: trimmedTeamName,
      leader_email: normalizedLeaderEmail,
      selected_theme: payload.selected_theme,
      project_title: payload.project_title.trim(),
      abstract: payload.abstract.trim(),
      pptx_url: storagePath,
      round_status: "ROUND_1_SUBMITTED",
      is_paid: false,
    })
    .select("*")
    .single();

  if (teamError?.code === "23503") {
    // Foreign key mismatch on user_id -> resolve actual auth.users UUID by email
    const { data: usersPage } = await admin.auth.admin.listUsers({
      page: 1,
      perPage: 1000,
    });
    const matched = usersPage?.users?.find(
      (u) => u.email?.toLowerCase() === normalizedLeaderEmail
    );
    if (matched?.id) {
      effectiveUserId = matched.id;
      const retry = await admin
        .from("teams")
        .insert({
          user_id: effectiveUserId,
          team_name: trimmedTeamName,
          leader_email: normalizedLeaderEmail,
          selected_theme: payload.selected_theme,
          project_title: payload.project_title.trim(),
          abstract: payload.abstract.trim(),
          pptx_url: storagePath,
          round_status: "ROUND_1_SUBMITTED",
          is_paid: false,
        })
        .select("*")
        .single();
      createdTeam = retry.data;
      teamError = retry.error;
    }
  }

  if (teamError || !createdTeam) {
    console.error("[createTeamWithSubmission] teams insert error:", teamError);
    await admin.storage.from("pptx-submissions").remove([storagePath]);
    if (teamError?.code === "23505") {
      throw new AppError(
        "This team name or account registration already exists.",
        409
      );
    }
    if (teamError?.code === "42501") {
      const keyKind = describeSupabaseKeyKind(process.env.SUPABASE_SERVICE_ROLE_KEY?.trim());
      throw new AppError(
        `Database permission error (key=${keyKind}): ${teamError.message ?? "RLS blocked insert"}.`,
        500
      );
    }
    throw new AppError(
      `Failed to create team registration (${teamError?.code ?? "DB_ERROR"}: ${teamError?.message ?? "unknown"}).`,
      500
    );
  }

  const memberRows = [
    {
      team_id: createdTeam.id,
      full_name: payload.leader.full_name.trim(),
      email: normalizedLeaderEmail,
      phone: payload.leader.phone.trim(),
      college_name: payload.leader.college_name.trim(),
      department_year: payload.leader.department_year.trim(),
      is_leader: true,
    },
    ...payload.teammates.slice(0, 3).map((m) => ({
      team_id: createdTeam.id,
      full_name: m.full_name.trim(),
      email: normalizeEmail(m.email),
      phone: m.phone.trim(),
      college_name: m.college_name.trim(),
      department_year: null,
      is_leader: false,
    })),
  ];

  const { data: createdMembers, error: memberError } = await admin
    .from("teammates")
    .insert(memberRows)
    .select("*");

  if (memberError) {
    await admin.from("teams").delete().eq("id", createdTeam.id);
    await admin.storage.from("pptx-submissions").remove([storagePath]);
    throw new AppError("Failed to save team member details.", 500);
  }

  return {
    ...(createdTeam as TeamRecord),
    teammates: (createdMembers as TeammateRecord[]) ?? [],
    payments: [],
  };
}

export async function getAllTeamsForAdmin(
  limit = 1000
): Promise<TeamWithDetails[]> {
  const safeLimit = Math.min(Math.max(1, limit), 2000);
  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const membersByTeam = new Map<string, TeammateRecord[]>();
    for (const m of db.teammates) {
      const list = membersByTeam.get(m.team_id);
      if (list) list.push(m);
      else membersByTeam.set(m.team_id, [m]);
    }
    const paymentsByTeam = new Map<string, Round2PaymentRecord[]>();
    for (const p of db.round2_payments) {
      const list = paymentsByTeam.get(p.team_id);
      if (list) list.push(p);
      else paymentsByTeam.set(p.team_id, [p]);
    }
    for (const list of paymentsByTeam.values()) {
      list.sort((a, b) => b.paid_at.localeCompare(a.paid_at));
    }

    return db.teams
      .slice()
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .slice(0, safeLimit)
      .map((team) => ({
        ...team,
        teammates: membersByTeam.get(team.id) ?? [],
        payments: paymentsByTeam.get(team.id) ?? [],
      }));
  }

  const admin = createSupabaseAdminClient();
  const [{ data: teams }, { data: teammates }, { data: payments }] =
    await Promise.all([
      admin
        .from("teams")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(safeLimit),
      admin
        .from("teammates")
        .select("*")
        .order("is_leader", { ascending: false })
        .limit(safeLimit * 4),
      admin
        .from("round2_payments")
        .select("*")
        .order("paid_at", { ascending: false })
        .limit(safeLimit * 2),
    ]);

  const teamRows = (teams as TeamRecord[]) ?? [];
  const memberRows = (teammates as TeammateRecord[]) ?? [];
  const paymentRows = (payments as Round2PaymentRecord[]) ?? [];

  const membersByTeam = new Map<string, TeammateRecord[]>();
  for (const m of memberRows) {
    const list = membersByTeam.get(m.team_id);
    if (list) list.push(m);
    else membersByTeam.set(m.team_id, [m]);
  }

  const paymentsByTeam = new Map<string, Round2PaymentRecord[]>();
  for (const p of paymentRows) {
    const list = paymentsByTeam.get(p.team_id);
    if (list) list.push(p);
    else paymentsByTeam.set(p.team_id, [p]);
  }

  return teamRows.map((team) => ({
    ...team,
    teammates: membersByTeam.get(team.id) ?? [],
    payments: paymentsByTeam.get(team.id) ?? [],
  }));
}

export async function updateTeamRoundStatus(
  teamId: string,
  roundStatus: RoundStatus
): Promise<TeamRecord> {
  if (!isUuid(teamId)) {
    throw new AppError("Invalid team identifier.", 400);
  }

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const team = db.teams.find((t) => t.id === teamId);
    if (!team) throw new AppError("Team not found.", 404);

    if (roundStatus === "VC_FINALIST") {
      const existingFinalist = db.teams.find(
        (t) =>
          t.selected_theme === team.selected_theme &&
          t.round_status === "VC_FINALIST" &&
          t.id !== team.id
      );
      if (existingFinalist) {
        throw new AppError(
          `Theme "${team.selected_theme}" already has a VC Finalist (${existingFinalist.team_name}). Demote that team first before selecting a replacement.`,
          409
        );
      }
    }

    team.round_status = roundStatus;
    writeLocalDb(db);
    return team;
  }

  const admin = createSupabaseAdminClient();
  const { data: team, error: findErr } = await admin
    .from("teams")
    .select("*")
    .eq("id", teamId)
    .single();
  if (findErr || !team) throw new AppError("Team not found.", 404);

  if (roundStatus === "VC_FINALIST") {
    const { data: existingFinalist } = await admin
      .from("teams")
      .select("id, team_name")
      .eq("selected_theme", team.selected_theme)
      .eq("round_status", "VC_FINALIST")
      .neq("id", team.id)
      .maybeSingle();

    if (existingFinalist) {
      throw new AppError(
        `Theme "${team.selected_theme}" already has a VC Finalist (${existingFinalist.team_name}). Demote that team first before selecting a replacement.`,
        409
      );
    }
  }

  const { data: updated, error } = await admin
    .from("teams")
    .update({ round_status: roundStatus })
    .eq("id", teamId)
    .select("*")
    .single();

  if (error || !updated) {
    throw new AppError("Failed to update team status.", 500);
  }
  return updated as TeamRecord;
}

export async function submitManualPayment(params: {
  userId: string;
  userEmail: string;
  team_id: string;
  payer_name: string;
  payer_email: string;
  transaction_id: string;
}): Promise<Round2PaymentRecord> {
  if (!isUuid(params.team_id)) {
    throw new AppError("Invalid team identifier.", 400);
  }

  const settings = await getEventSettings();
  const amount = settings.round2_fee_inr;
  const normalizedTxn = params.transaction_id.trim().toUpperCase();
  const normalizedUserEmail = normalizeEmail(params.userEmail);

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const team = db.teams.find((t) => t.id === params.team_id);
    if (!team) throw new AppError("Team not found.", 404);
    if (
      team.user_id !== params.userId &&
      normalizeEmail(team.leader_email) !== normalizedUserEmail
    ) {
      throw new AppError("Unauthorized team payment submission.", 403);
    }
    if (team.round_status === "ROUND_1_SUBMITTED") {
      throw new AppError(
        "Round 2 payment unlocks only after your team is shortlisted for Round 2.",
        400
      );
    }
    if (team.is_paid) {
      throw new AppError("Round 2 fee is already verified for this team.", 409);
    }

    const existingPending = db.round2_payments.find(
      (p) => p.team_id === team.id && p.payment_status === "PENDING"
    );
    if (existingPending) {
      throw new AppError(
        "A Round 2 payment for your team is already pending verification.",
        409
      );
    }

    const dupTxn = db.round2_payments.find(
      (p) => p.transaction_id.trim().toUpperCase() === normalizedTxn
    );
    if (dupTxn) {
      throw new AppError(
        "This Transaction / UTR ID has already been submitted.",
        409
      );
    }

    const record: Round2PaymentRecord = {
      id: crypto.randomUUID(),
      team_id: team.id,
      payer_name: params.payer_name.trim(),
      payer_email: normalizeEmail(params.payer_email),
      amount,
      transaction_id: normalizedTxn,
      payment_method: "MANUAL_UPI",
      payment_status: "PENDING",
      paid_at: new Date().toISOString(),
    };

    db.round2_payments.push(record);
    writeLocalDb(db);
    return record;
  }

  const admin = createSupabaseAdminClient();
  const { data: team } = await admin
    .from("teams")
    .select("*")
    .eq("id", params.team_id)
    .maybeSingle();

  if (!team) throw new AppError("Team not found.", 404);
  if (
    team.user_id !== params.userId &&
    normalizeEmail(team.leader_email) !== normalizedUserEmail
  ) {
    throw new AppError("Unauthorized team payment submission.", 403);
  }
  if (team.round_status === "ROUND_1_SUBMITTED") {
    throw new AppError(
      "Round 2 payment unlocks only after your team is shortlisted for Round 2.",
      400
    );
  }
  if (team.is_paid) {
    throw new AppError("Round 2 fee is already verified for this team.", 409);
  }

  const { data: existingPending } = await admin
    .from("round2_payments")
    .select("id")
    .eq("team_id", team.id)
    .eq("payment_status", "PENDING")
    .maybeSingle();

  if (existingPending) {
    throw new AppError(
      "A Round 2 payment for your team is already pending verification.",
      409
    );
  }

  const { data: inserted, error } = await admin
    .from("round2_payments")
    .insert({
      team_id: team.id,
      payer_name: params.payer_name.trim(),
      payer_email: normalizeEmail(params.payer_email),
      amount,
      transaction_id: normalizedTxn,
      payment_method: "MANUAL_UPI",
      payment_status: "PENDING",
    })
    .select("*")
    .single();

  if (error || !inserted) {
    if (error?.code === "23505") {
      throw new AppError(
        "This Transaction / UTR ID has already been submitted.",
        409
      );
    }
    throw new AppError("Failed to record payment submission.", 500);
  }

  return inserted as Round2PaymentRecord;
}

export async function verifyRound2Payment(
  paymentId: string,
  paymentStatus: PaymentStatus
): Promise<Round2PaymentRecord> {
  if (!isUuid(paymentId)) {
    throw new AppError("Invalid payment identifier.", 400);
  }

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const payment = db.round2_payments.find((p) => p.id === paymentId);
    if (!payment) throw new AppError("Payment record not found.", 404);

    const team = db.teams.find((t) => t.id === payment.team_id);
    if (!team) throw new AppError("Associated team not found.", 404);
    if (
      paymentStatus === "VERIFIED" &&
      team.round_status === "ROUND_1_SUBMITTED"
    ) {
      throw new AppError(
        "Team must be shortlisted for Round 2 before payment can be verified.",
        400
      );
    }

    payment.payment_status = paymentStatus;
    team.is_paid = paymentStatus === "VERIFIED";
    writeLocalDb(db);
    return payment;
  }

  const admin = createSupabaseAdminClient();
  const { data: existing, error: lookupErr } = await admin
    .from("round2_payments")
    .select("*")
    .eq("id", paymentId)
    .maybeSingle();

  if (lookupErr || !existing) {
    throw new AppError("Payment record not found.", 404);
  }

  const { data: team } = await admin
    .from("teams")
    .select("id, round_status")
    .eq("id", existing.team_id)
    .maybeSingle();

  if (!team) {
    throw new AppError("Associated team not found.", 404);
  }
  if (
    paymentStatus === "VERIFIED" &&
    team.round_status === "ROUND_1_SUBMITTED"
  ) {
    throw new AppError(
      "Team must be shortlisted for Round 2 before payment can be verified.",
      400
    );
  }

  const { data: updated, error } = await admin
    .from("round2_payments")
    .update({ payment_status: paymentStatus })
    .eq("id", paymentId)
    .select("*")
    .single();

  if (error || !updated) {
    throw new AppError("Payment status update failed.", 500);
  }

  await admin
    .from("teams")
    .update({ is_paid: paymentStatus === "VERIFIED" })
    .eq("id", updated.team_id);

  return updated as Round2PaymentRecord;
}

export async function createQuery(input: {
  name: string;
  email: string;
  team_name?: string;
  category: string;
  message: string;
}): Promise<QueryRecord> {
  const ticketId = `GEN27-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const record: QueryRecord = {
      id: crypto.randomUUID(),
      ticket_id: ticketId,
      name: input.name.trim(),
      email: normalizeEmail(input.email),
      team_name: input.team_name?.trim() || null,
      category: input.category,
      message: input.message.trim(),
      status: "OPEN",
      created_at: new Date().toISOString(),
    };
    db.queries.unshift(record);
    writeLocalDb(db);
    return record;
  }

  const admin = createSupabaseAdminClient();
  const { data, error } = await admin
    .from("queries")
    .insert({
      ticket_id: ticketId,
      name: input.name.trim(),
      email: normalizeEmail(input.email),
      team_name: input.team_name?.trim() || null,
      category: input.category,
      message: input.message.trim(),
      status: "OPEN",
    })
    .select("*")
    .single();

  if (error || !data) {
    throw new AppError("Failed to submit query.", 500);
  }
  return data as QueryRecord;
}

export async function getAllQueries(): Promise<QueryRecord[]> {
  if (!isSupabaseConfigured()) {
    return readLocalDb().queries;
  }

  const admin = createSupabaseAdminClient();
  const { data, error } = await admin
    .from("queries")
    .select("*")
    .order("created_at", { ascending: false });
  if (error) throw new AppError("Failed to load support queries.", 500);
  return (data as QueryRecord[]) ?? [];
}

export async function updateQueryStatus(
  queryId: string,
  status: QueryStatus
): Promise<QueryRecord> {
  if (!isUuid(queryId)) {
    throw new AppError("Invalid query identifier.", 400);
  }

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const query = db.queries.find((q) => q.id === queryId);
    if (!query) throw new AppError("Query not found.", 404);
    query.status = status;
    writeLocalDb(db);
    return query;
  }

  const admin = createSupabaseAdminClient();
  const { data, error } = await admin
    .from("queries")
    .update({ status })
    .eq("id", queryId)
    .select("*")
    .maybeSingle();
  if (error) throw new AppError("Failed to update query status.", 500);
  if (!data) throw new AppError("Query not found.", 404);
  return data as QueryRecord;
}

export async function getTeamPptxDownload(teamId: string): Promise<{
  team: TeamRecord;
  buffer?: Buffer;
  fileName: string;
  signedUrl?: string;
}> {
  if (!isUuid(teamId)) {
    throw new AppError("Invalid team identifier.", 400);
  }

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const team = db.teams.find((t) => t.id === teamId);
    if (!team) throw new AppError("Team not found.", 404);
    const file = readLocalPptx(team.pptx_url);
    if (!file) throw new AppError("PPTX file not found on storage.", 404);
    return {
      team,
      buffer: file.buffer,
      fileName: team.pptx_filename || file.fileName,
    };
  }

  const admin = createSupabaseAdminClient();
  const { data: team, error } = await admin
    .from("teams")
    .select("*")
    .eq("id", teamId)
    .maybeSingle();
  if (error || !team) throw new AppError("Team not found.", 404);

  const { data: signed, error: signErr } = await admin.storage
    .from("pptx-submissions")
    .createSignedUrl(team.pptx_url, 120, { download: true });

  if (signErr || !signed?.signedUrl) {
    throw new AppError("Could not generate download link.", 500);
  }

  return {
    team: team as TeamRecord,
    signedUrl: signed.signedUrl,
    fileName: team.pptx_url.split("/").pop() || `${team.team_name}.pptx`,
  };
}

export async function resetParticipantPassword(
  email: string,
  newPassword: string
): Promise<{ email: string }> {
  const normalized = normalizeEmail(email);

  if (!isSupabaseConfigured()) {
    const db = readLocalDb();
    const user = db.users.find((u) => normalizeEmail(u.email) === normalized);
    if (!user) {
      throw new AppError("Participant account not found.", 404);
    }
    user.passwordHash = hashPassword(newPassword);
    writeLocalDb(db);
    return { email: user.email };
  }

  const admin = createSupabaseAdminClient();
  let page = 1;
  let matchedUserId: string | null = null;

  while (true) {
    const { data, error } = await admin.auth.admin.listUsers({
      page,
      perPage: 1000,
    });
    if (error) {
      throw new AppError("Failed to look up participant account.", 500);
    }
    const found = data.users.find(
      (u) => u.email?.toLowerCase() === normalized
    );
    if (found) {
      matchedUserId = found.id;
      break;
    }
    if (data.users.length < 1000) break;
    page += 1;
  }

  if (!matchedUserId) {
    throw new AppError("Participant account not found.", 404);
  }

  const { error: updateErr } = await admin.auth.admin.updateUserById(
    matchedUserId,
    {
      password: newPassword,
      email_confirm: true,
    }
  );
  if (updateErr) {
    throw new AppError("Failed to update participant password.", 500);
  }

  return { email: normalized };
}
