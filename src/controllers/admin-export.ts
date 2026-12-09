import { isAdminAuthenticated } from "../auth/auth";
import { isSupabaseAdminConfigured } from "../db/config";
import { getAllTeamsForAdmin } from "../db/repository";
import { createSupabaseAdminClient } from "../db/supabase";
import { jsonResponse } from "../http/response";
import type { TeammateRecord } from "../types/genesis";

function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  const raw = value === null || value === undefined ? "" : String(value);
  // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  const escaped = neutralized.replace(/"/g, '""');
  return `"${escaped}"`;
}

function formatTeammate(member: TeammateRecord | undefined): string {
  if (!member) return "";
  return `${member.full_name} | ${member.email} | ${member.phone} | ${member.college_name}`;
}

export async function GET(request: Request): Promise<Response> {
  const authenticated = await isAdminAuthenticated(request);
  if (!authenticated) {
    return jsonResponse({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    const teams = await getAllTeamsForAdmin();
    const { origin } = new URL(request.url);

    const headers = [
      "Team ID",
      "Team Name",
      "Selected Theme",
      "Project Title",
      "Abstract",
      "Leader Name",
      "Leader Email",
      "Leader Phone",
      "Leader College",
      "Leader Dept/Year",
      "Teammate 2",
      "Teammate 3",
      "Teammate 4",
      "Round 1 PPTX File",
      "Round 1 PPTX Download URL",
      "Current Round Status",
      "Round 2 Shortlisted",
      "Round 3 VC Finalist",
      "Round 2 Paid",
      "Round 2 Fee (INR)",
      "Round 2 Payment Status",
      "Transaction / UTR / Razorpay ID",
      "Payer Name",
      "Payer Email",
      "Registered At",
    ];

    const useSignedUrls = isSupabaseAdminConfigured();
    const admin = useSignedUrls ? createSupabaseAdminClient() : null;

    const rows = await Promise.all(
      teams.map(async (team) => {
        const leader = team.teammates.find((m) => m.is_leader);
        const others = team.teammates.filter((m) => !m.is_leader);
        const latestPayment = team.payments[0];
        const pptxName =
          team.pptx_filename || team.pptx_url.split("/").pop() || "submission.pptx";

        let pptxDownloadUrl = `${origin}/api/files/download?teamId=${encodeURIComponent(
          team.id
        )}`;
        if (admin && team.pptx_url) {
          const { data: signed } = await admin.storage
            .from("pptx-submissions")
            .createSignedUrl(team.pptx_url, 60 * 60 * 24 * 7);
          if (signed?.signedUrl) {
            pptxDownloadUrl = signed.signedUrl;
          }
        }

        const isRound2Shortlisted =
          team.round_status === "SHORTLISTED_ROUND_2" ||
          team.round_status === "VC_FINALIST";
        const isRound3Finalist = team.round_status === "VC_FINALIST";

        return [
          `GEN27-${team.id.slice(0, 8).toUpperCase()}`,
          team.team_name,
          team.selected_theme,
          team.project_title,
          team.abstract,
          leader?.full_name ?? "",
          leader?.email ?? team.leader_email,
          leader?.phone ?? "",
          leader?.college_name ?? "",
          leader?.department_year ?? "",
          formatTeammate(others[0]),
          formatTeammate(others[1]),
          formatTeammate(others[2]),
          pptxName,
          pptxDownloadUrl,
          team.round_status,
          isRound2Shortlisted ? "YES" : "NO",
          isRound3Finalist ? "YES" : "NO",
          team.is_paid ? "YES" : "NO",
          latestPayment?.amount ?? "",
          latestPayment?.payment_status ?? (team.is_paid ? "VERIFIED" : "NONE"),
          latestPayment?.transaction_id ?? "",
          latestPayment?.payer_name ?? "",
          latestPayment?.payer_email ?? "",
          team.created_at,
        ]
          .map(escapeCsvCell)
          .join(",");
      })
    );

    const csvContent = "\uFEFF" + [headers.map(escapeCsvCell).join(","), ...rows].join("\r\n");
    const dateSlug = new Date().toISOString().slice(0, 10);

    return new Response(csvContent, {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="genesis-27-backup-${dateSlug}.csv"`,
        "Cache-Control": "private, no-store",
      },
    });
  } catch {
    return jsonResponse(
      { error: "Failed to generate backup spreadsheet." },
      { status: 500 }
    );
  }
}
