import { z } from "zod";
import { THEME_TITLES } from "../config/themes";

const phoneSchema = z
  .string()
  .trim()
  .regex(/^[+\d\s()-]{10,18}$/, "Enter a valid phone number (at least 10 digits)")
  .refine((val) => {
    const digits = val.replace(/\D/g, "");
    return digits.length >= 10 && digits.length <= 15;
  }, "Phone number must contain between 10 and 15 digits");

export const teammateInputSchema = z.object({
  full_name: z
    .string()
    .trim()
    .min(2, "Full name must be at least 2 characters")
    .max(100, "Full name must be under 100 characters"),
  email: z.string().trim().toLowerCase().email("Valid email address is required"),
  phone: phoneSchema,
  college_name: z
    .string()
    .trim()
    .min(2, "College name is required")
    .max(150, "College name must be under 150 characters"),
});

export const leaderInputSchema = teammateInputSchema.extend({
  department_year: z
    .string()
    .trim()
    .min(2, "Department & Year is required")
    .max(100, "Department & Year must be under 100 characters"),
});

export const teamRegistrationSchema = z
  .object({
    team_name: z
      .string()
      .trim()
      .min(2, "Team name must be at least 2 characters")
      .max(60, "Team name must be under 60 characters"),
    selected_theme: z.enum(THEME_TITLES, {
      message: "Please select exactly one of the 6 official hackathon themes",
    }),
    project_title: z
      .string()
      .trim()
      .min(3, "Project title must be at least 3 characters")
      .max(120, "Project title must be under 120 characters"),
    abstract: z
      .string()
      .trim()
      .min(30, "Abstract must be at least 30 characters")
      .max(1200, "Abstract must be under 1200 characters"),
    leader: leaderInputSchema,
    teammates: z
      .array(teammateInputSchema)
      .max(3, "Maximum 3 additional teammates allowed (4 total members)"),
  })
  .superRefine((val, ctx) => {
    const seen = new Set<string>();
    seen.add(val.leader.email.toLowerCase());
    val.teammates.forEach((member, idx) => {
      const email = member.email.toLowerCase();
      if (seen.has(email)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["teammates", idx, "email"],
          message: `Duplicate member email "${member.email}". Every team member must have a unique email address.`,
        });
      }
      seen.add(email);
    });
  });

export const manualPaymentSchema = z.object({
  team_id: z.string().uuid("Invalid team identifier"),
  payer_name: z.string().trim().min(2, "Payer name is required").max(100),
  payer_email: z
    .string()
    .trim()
    .toLowerCase()
    .email("Valid payer email is required"),
  transaction_id: z
    .string()
    .trim()
    .toUpperCase()
    .min(6, "Enter a valid UPI Transaction / UTR ID (min 6 characters)")
    .max(64, "Transaction ID is too long")
    .regex(
      /^[A-Z0-9_-]+$/,
      "Transaction ID may only contain letters, numbers, - or _"
    ),
});

export const querySubmissionSchema = z.object({
  name: z.string().trim().min(2, "Your name is required").max(100),
  email: z.string().trim().toLowerCase().email("Valid email address is required"),
  team_name: z.string().trim().max(80).optional().default(""),
  category: z.enum([
    "Registration & Team Rules",
    "Theme Selection",
    "PPTX Upload Issue",
    "Round 2 Payment & Verification",
    "Round 3 VC Interview",
    "Other Technical Support",
  ]),
  message: z
    .string()
    .trim()
    .min(10, "Please describe your query in at least 10 characters")
    .max(2000, "Query message must be under 2000 characters"),
});
