export type RoundStatus =
  | "ROUND_1_SUBMITTED"
  | "SHORTLISTED_ROUND_2"
  | "VC_FINALIST"
  | "KICKED_OFF";

export type PaymentStatus = "PENDING" | "VERIFIED" | "FAILED";
export type PaymentMethod = "MANUAL_UPI" | "RAZORPAY" | "STRIPE";
export type QueryStatus = "OPEN" | "IN_PROGRESS" | "RESOLVED";

export interface TeammateRecord {
  id: string;
  team_id: string;
  full_name: string;
  email: string;
  phone: string;
  college_name: string;
  department_year?: string | null;
  is_leader: boolean;
  created_at: string;
}

export interface TeamRecord {
  id: string;
  user_id: string;
  team_name: string;
  leader_email: string;
  selected_theme: string;
  project_title: string;
  abstract: string;
  pptx_url: string;
  pptx_filename?: string;
  round_status: RoundStatus;
  is_paid: boolean;
  created_at: string;
}

export interface Round2PaymentRecord {
  id: string;
  team_id: string;
  payer_name: string;
  payer_email: string;
  amount: number;
  transaction_id: string;
  payment_method: PaymentMethod;
  payment_status: PaymentStatus;
  paid_at: string;
}

export interface QueryRecord {
  id: string;
  ticket_id: string;
  name: string;
  email: string;
  team_name: string | null;
  category: string;
  message: string;
  status: QueryStatus;
  created_at: string;
}

export interface EventSettings {
  round2_fee_inr: number;
  upi_id: string;
  upi_payee_name: string;
  prize_pool_status: string;
  prize_pool_badge: string;
  registration_open: boolean;
}

export interface TeamWithDetails extends TeamRecord {
  teammates: TeammateRecord[];
  payments: Round2PaymentRecord[];
}

export type UserRole = "participant" | "admin";

export interface SessionUser {
  id: string;
  email: string;
  role?: UserRole;
}
