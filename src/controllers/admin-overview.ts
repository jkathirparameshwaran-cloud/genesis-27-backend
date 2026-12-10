import { z } from "zod";
import { isAdminAuthenticated } from "../auth/auth";
import {
  AppError,
  getAllQueries,
  getAllTeamsForAdmin,
  getEventSettings,
  resetParticipantPassword,
  updateEventSettings,
  updateQueryStatus,
  updateTeamRoundStatus,
  verifyRound2Payment,
} from "../db/repository";
import { jsonResponse, type PendingCookie } from "../http/response";
import { verifySameOrigin } from "../security/security";

const patchSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("team_status"),
    teamId: z.string().uuid("Invalid team identifier"),
    roundStatus: z.enum([
      "ROUND_1_SUBMITTED",
      "SHORTLISTED_ROUND_2",
      "VC_FINALIST",
      "KICKED_OFF",
    ]),
  }),
  z.object({
    type: z.literal("payment_status"),
    paymentId: z.string().uuid("Invalid payment identifier"),
    paymentStatus: z.enum(["PENDING", "VERIFIED", "FAILED"]),
  }),
  z.object({
    type: z.literal("query_status"),
    queryId: z.string().uuid("Invalid query identifier"),
    status: z.enum(["OPEN", "IN_PROGRESS", "RESOLVED"]),
  }),
  z.object({
    type: z.literal("settings"),
    updates: z.object({
      round2_fee_inr: z.number().int().positive().max(100000).optional(),
      upi_id: z.string().trim().min(3).max(120).optional(),
      upi_payee_name: z.string().trim().min(2).max(120).optional(),
      prize_pool_status: z.string().trim().min(2).max(120).optional(),
      prize_pool_badge: z.string().trim().min(2).max(120).optional(),
      registration_open: z.boolean().optional(),
    }),
  }),
  z.object({
    type: z.literal("reset_password"),
    email: z.string().trim().email("Enter a valid participant email"),
    newPassword: z
      .string()
      .min(8, "New password must be at least 8 characters")
      .max(128),
  }),
]);

export async function GET(request: Request): Promise<Response> {
  const pendingCookies: PendingCookie[] = [];
  const isAdmin = await isAdminAuthenticated(request, pendingCookies);
  if (!isAdmin) {
    return jsonResponse(
      { error: "Unauthorized" },
      { status: 401 },
      pendingCookies
    );
  }

  try {
    const [teams, queries, settings] = await Promise.all([
      getAllTeamsForAdmin(),
      getAllQueries(),
      getEventSettings(request, pendingCookies),
    ]);
    return jsonResponse(
      { teams, queries, settings },
      { headers: { "Cache-Control": "private, no-store" } },
      pendingCookies
    );
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status });
    }
    return jsonResponse(
      { error: "Failed to load admin overview." },
      { status: 500 }
    );
  }
}

export async function PATCH(request: Request): Promise<Response> {
  if (!verifySameOrigin(request)) {
    return jsonResponse({ error: "Forbidden origin." }, { status: 403 });
  }

  const pendingCookies: PendingCookie[] = [];
  const isAdmin = await isAdminAuthenticated(request, pendingCookies);
  if (!isAdmin) {
    return jsonResponse(
      { error: "Unauthorized" },
      { status: 401 },
      pendingCookies
    );
  }

  try {
    const body = await request.json().catch(() => null);
    if (!body) {
      return jsonResponse({ error: "Invalid JSON payload." }, { status: 400 });
    }
    const parsed = patchSchema.safeParse(body);
    if (!parsed.success) {
      return jsonResponse(
        { error: parsed.error.issues[0]?.message ?? "Invalid action payload" },
        { status: 400 }
      );
    }

    const action = parsed.data;
    if (action.type === "team_status") {
      const team = await updateTeamRoundStatus(action.teamId, action.roundStatus);
      return jsonResponse({ team }, {}, pendingCookies);
    }
    if (action.type === "payment_status") {
      const payment = await verifyRound2Payment(
        action.paymentId,
        action.paymentStatus
      );
      return jsonResponse({ payment }, {}, pendingCookies);
    }
    if (action.type === "query_status") {
      const query = await updateQueryStatus(action.queryId, action.status);
      return jsonResponse({ query }, {}, pendingCookies);
    }
    if (action.type === "reset_password") {
      const result = await resetParticipantPassword(
        action.email,
        action.newPassword
      );
      return jsonResponse({ reset: result }, {}, pendingCookies);
    }
    const settings = await updateEventSettings(action.updates);
    return jsonResponse({ settings }, {}, pendingCookies);
  } catch (error) {
    if (error instanceof AppError) {
      return jsonResponse({ error: error.message }, { status: error.status });
    }
    return jsonResponse({ error: "Update failed." }, { status: 500 });
  }
}
