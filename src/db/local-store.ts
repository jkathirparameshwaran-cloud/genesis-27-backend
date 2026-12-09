import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import type {
  EventSettings,
  QueryRecord,
  Round2PaymentRecord,
  TeamRecord,
  TeammateRecord,
} from "../types/genesis";

export interface LocalUserRecord {
  id: string;
  email: string;
  passwordHash: string;
  created_at: string;
}

export interface LocalDatabase {
  users: LocalUserRecord[];
  teams: TeamRecord[];
  teammates: TeammateRecord[];
  round2_payments: Round2PaymentRecord[];
  queries: QueryRecord[];
  event_settings: EventSettings;
}

const DATA_DIR = path.join(process.cwd(), ".data");
const DB_PATH = path.join(DATA_DIR, "genesis27-db.json");
const UPLOADS_DIR = path.resolve(path.join(DATA_DIR, "uploads"));

function getDefaultSettings(): EventSettings {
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

function ensureStorageReady() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
  if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true, mode: 0o700 });
  }
  if (!fs.existsSync(DB_PATH)) {
    const initial: LocalDatabase = {
      users: [],
      teams: [],
      teammates: [],
      round2_payments: [],
      queries: [],
      event_settings: getDefaultSettings(),
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2), {
      encoding: "utf8",
      mode: 0o600,
    });
  }
}

export function readLocalDb(): LocalDatabase {
  ensureStorageReady();
  const raw = fs.readFileSync(DB_PATH, "utf8");
  const parsed = JSON.parse(raw) as Partial<LocalDatabase>;
  return {
    users: parsed.users ?? [],
    teams: parsed.teams ?? [],
    teammates: parsed.teammates ?? [],
    round2_payments: parsed.round2_payments ?? [],
    queries: parsed.queries ?? [],
    event_settings: {
      ...getDefaultSettings(),
      ...(parsed.event_settings ?? {}),
    },
  };
}

export function writeLocalDb(db: LocalDatabase): void {
  ensureStorageReady();
  const tempPath = `${DB_PATH}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tempPath, JSON.stringify(db, null, 2), {
    encoding: "utf8",
    mode: 0o600,
  });
  fs.renameSync(tempPath, DB_PATH);
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, original] = stored.split(":");
  if (!salt || !original) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const originalBuf = Buffer.from(original, "hex");
    if (derived.length !== originalBuf.length) return false;
    return crypto.timingSafeEqual(derived, originalBuf);
  } catch {
    return false;
  }
}

export function saveLocalPptx(
  userId: string,
  safeFileName: string,
  buffer: Buffer
): string {
  ensureStorageReady();
  const safeUserDirName = userId.replace(/[^a-zA-Z0-9_-]/g, "") || "user";
  const userDir = path.resolve(UPLOADS_DIR, safeUserDirName);
  if (!userDir.startsWith(`${UPLOADS_DIR}${path.sep}`)) {
    throw new Error("Invalid upload directory path.");
  }
  if (!fs.existsSync(userDir)) {
    fs.mkdirSync(userDir, { recursive: true, mode: 0o700 });
  }
  const safeBase = path.basename(safeFileName).replace(/[^a-zA-Z0-9._-]/g, "_");
  const relativeKey = `${safeUserDirName}/${Date.now()}-${safeBase}`;
  const fullPath = path.resolve(UPLOADS_DIR, relativeKey);
  if (!fullPath.startsWith(`${UPLOADS_DIR}${path.sep}`)) {
    throw new Error("Invalid file destination path.");
  }
  fs.writeFileSync(fullPath, buffer, { mode: 0o600 });
  return relativeKey;
}

export function readLocalPptx(
  storageKey: string
): { buffer: Buffer; fileName: string } | null {
  ensureStorageReady();
  if (!storageKey || storageKey.includes("\0")) return null;
  const fullPath = path.resolve(UPLOADS_DIR, storageKey);
  if (
    !fullPath.startsWith(`${UPLOADS_DIR}${path.sep}`) ||
    !fs.existsSync(fullPath)
  ) {
    return null;
  }
  const buffer = fs.readFileSync(fullPath);
  const baseName = path.basename(fullPath).replace(/^\d+-/, "");
  return { buffer, fileName: baseName };
}
