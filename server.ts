import crypto from "node:crypto";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import dotenv from "dotenv";
import express from "express";
import type { NextFunction, Request, Response } from "express";

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
const DB_PATH = process.env.SQLITE_DB_PATH || path.resolve(process.cwd(), "hms.db");
const COOKIE_NAME = "hms_session";

const ROLES = new Set(["ADMIN", "DOCTOR", "PATIENT", "RECEPTIONIST"]);
const APPOINTMENT_STATUSES = new Set(["CONFIRMED", "COMPLETED", "CANCELLED", "NO_SHOW"]);
const PAYMENT_METHODS = new Set(["CASH", "CARD", "UPI", "BANK_TRANSFER", "OTHER"]);

const db = new DatabaseSync(DB_PATH);
db.exec("PRAGMA foreign_keys = ON;");

function initDatabase(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS roles (
      role_id INTEGER PRIMARY KEY AUTOINCREMENT,
      role_name TEXT NOT NULL UNIQUE CHECK (role_name IN ('ADMIN', 'DOCTOR', 'PATIENT', 'RECEPTIONIST'))
    );

    INSERT OR IGNORE INTO roles (role_name)
    VALUES ('ADMIN'), ('DOCTOR'), ('PATIENT'), ('RECEPTIONIST');

    CREATE TABLE IF NOT EXISTS users (
      user_id INTEGER PRIMARY KEY AUTOINCREMENT,
      role_id INTEGER NOT NULL REFERENCES roles(role_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      phone TEXT UNIQUE,
      password_hash TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS doctors (
      doctor_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL UNIQUE REFERENCES users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      specialization TEXT NOT NULL,
      qualification TEXT,
      consultation_fee REAL NOT NULL DEFAULT 0.00 CHECK (consultation_fee >= 0),
      is_available INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS patients (
      patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL UNIQUE REFERENCES users(user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      patient_number TEXT NOT NULL UNIQUE,
      date_of_birth TEXT,
      gender TEXT,
      blood_group TEXT,
      address TEXT,
      emergency_contact_name TEXT,
      emergency_contact_phone TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS doctor_schedules (
      schedule_id INTEGER PRIMARY KEY AUTOINCREMENT,
      doctor_id INTEGER NOT NULL REFERENCES doctors(doctor_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      day_of_week INTEGER NOT NULL CHECK (day_of_week BETWEEN 1 AND 7),
      start_time TEXT NOT NULL,
      end_time TEXT NOT NULL CHECK (end_time > start_time),
      slot_minutes INTEGER NOT NULL DEFAULT 30 CHECK (slot_minutes BETWEEN 5 AND 240),
      is_active INTEGER NOT NULL DEFAULT 1,
      UNIQUE (doctor_id, day_of_week, start_time, end_time)
    );

    CREATE TABLE IF NOT EXISTS appointments (
      appointment_id INTEGER PRIMARY KEY AUTOINCREMENT,
      patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      doctor_id INTEGER NOT NULL REFERENCES doctors(doctor_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      booked_by_user_id INTEGER REFERENCES users(user_id) ON UPDATE RESTRICT ON DELETE SET NULL,
      appointment_date TEXT NOT NULL,
      start_time TEXT NOT NULL,
      end_time TEXT NOT NULL CHECK (end_time > start_time),
      status TEXT NOT NULL DEFAULT 'SCHEDULED' CHECK (status IN ('SCHEDULED','CONFIRMED','COMPLETED','CANCELLED','NO_SHOW')),
      reason TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE UNIQUE INDEX IF NOT EXISTS uq_doctor_appointment_slot
      ON appointments(doctor_id, appointment_date, start_time)
      WHERE status IN ('SCHEDULED', 'CONFIRMED');

    CREATE INDEX IF NOT EXISTS idx_appointments_patient_date ON appointments(patient_id, appointment_date);
    CREATE INDEX IF NOT EXISTS idx_appointments_doctor_date ON appointments(doctor_id, appointment_date);
    CREATE INDEX IF NOT EXISTS idx_appointments_status_date ON appointments(status, appointment_date);

    CREATE TABLE IF NOT EXISTS medical_records (
      record_id INTEGER PRIMARY KEY AUTOINCREMENT,
      patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      doctor_id INTEGER NOT NULL REFERENCES doctors(doctor_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      appointment_id INTEGER REFERENCES appointments(appointment_id) ON UPDATE RESTRICT ON DELETE SET NULL,
      recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      symptoms TEXT,
      diagnosis TEXT,
      treatment_notes TEXT,
      allergies TEXT,
      follow_up_date TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_records_patient_date ON medical_records(patient_id, recorded_at);

    CREATE TABLE IF NOT EXISTS prescriptions (
      prescription_id INTEGER PRIMARY KEY AUTOINCREMENT,
      record_id INTEGER NOT NULL REFERENCES medical_records(record_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      prescribed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      instructions TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_prescriptions_record ON prescriptions(record_id);

    CREATE TABLE IF NOT EXISTS prescription_items (
      prescription_item_id INTEGER PRIMARY KEY AUTOINCREMENT,
      prescription_id INTEGER NOT NULL REFERENCES prescriptions(prescription_id) ON UPDATE RESTRICT ON DELETE CASCADE,
      medicine_name TEXT NOT NULL,
      dosage TEXT,
      frequency TEXT,
      duration TEXT,
      quantity REAL CHECK (quantity IS NULL OR quantity > 0),
      notes TEXT
    );

    CREATE TABLE IF NOT EXISTS invoices (
      invoice_id INTEGER PRIMARY KEY AUTOINCREMENT,
      patient_id INTEGER NOT NULL REFERENCES patients(patient_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      appointment_id INTEGER REFERENCES appointments(appointment_id) ON UPDATE RESTRICT ON DELETE SET NULL,
      invoice_number TEXT NOT NULL UNIQUE,
      invoice_date TEXT NOT NULL,
      due_date TEXT,
      subtotal REAL NOT NULL DEFAULT 0.00 CHECK (subtotal >= 0),
      discount REAL NOT NULL DEFAULT 0.00 CHECK (discount >= 0 AND discount <= subtotal),
      tax REAL NOT NULL DEFAULT 0.00 CHECK (tax >= 0),
      total_amount REAL NOT NULL CHECK (total_amount >= 0),
      status TEXT NOT NULL DEFAULT 'UNPAID' CHECK (status IN ('UNPAID','PARTIALLY_PAID','PAID','VOID')),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_invoices_patient_date ON invoices(patient_id, invoice_date);
    CREATE INDEX IF NOT EXISTS idx_invoices_status ON invoices(status);

    CREATE TABLE IF NOT EXISTS payments (
      payment_id INTEGER PRIMARY KEY AUTOINCREMENT,
      invoice_id INTEGER NOT NULL REFERENCES invoices(invoice_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
      amount REAL NOT NULL CHECK (amount > 0),
      payment_date TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      payment_method TEXT NOT NULL CHECK (payment_method IN ('CASH','CARD','UPI','BANK_TRANSFER','OTHER')),
      transaction_reference TEXT UNIQUE,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','SUCCESS','FAILED','REFUNDED')),
      received_by_user_id INTEGER REFERENCES users(user_id) ON UPDATE RESTRICT ON DELETE SET NULL
    );

    CREATE INDEX IF NOT EXISTS idx_payments_invoice_date ON payments(invoice_id, payment_date);

    CREATE TABLE IF NOT EXISTS audit_logs (
      audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER REFERENCES users(user_id) ON UPDATE RESTRICT ON DELETE SET NULL,
      action TEXT NOT NULL,
      entity_name TEXT NOT NULL,
      entity_id INTEGER,
      action_details TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_audit_user_date ON audit_logs(user_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_logs(entity_name, entity_id);

    CREATE TABLE IF NOT EXISTS revoked_tokens (
      jti TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL,
      revoked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);

  // Ensure any existing DOCTOR user has a doctor profile and default schedule rows.
  const orphanDoctors = db
    .prepare(
      `SELECT u.user_id FROM users u
       JOIN roles r ON r.role_id = u.role_id
       LEFT JOIN doctors d ON d.user_id = u.user_id
       WHERE r.role_name = 'DOCTOR' AND d.doctor_id IS NULL`
    )
    .all() as Array<{ user_id: number }>;
  for (const row of orphanDoctors) {
    db.prepare("INSERT INTO doctors (user_id, specialization) VALUES (?, 'General Medicine')").run(row.user_id);
  }
  const allDoctors = db.prepare("SELECT doctor_id FROM doctors").all() as Array<{ doctor_id: number }>;
  for (const d of allDoctors) {
    seedDefaultDoctorSchedules(d.doctor_id);
  }
}

function seedDefaultDoctorSchedules(doctorId: number): void {
  const existing = db.prepare("SELECT COUNT(*) AS cnt FROM doctor_schedules WHERE doctor_id = ?").get(doctorId) as {
    cnt: number;
  };
  if (existing.cnt === 0) {
    const stmt = db.prepare(
      `INSERT OR IGNORE INTO doctor_schedules (doctor_id, day_of_week, start_time, end_time, slot_minutes)
       VALUES (?, ?, '09:00:00', '17:00:00', 30)`
    );
    for (let day = 1; day <= 6; day++) {
      stmt.run(doctorId, day);
    }
  }
}

initDatabase();

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password: string, stored: string): { valid: boolean; needsRehash: boolean } {
  if (!stored || !password) return { valid: false, needsRehash: false };

  // Node native scrypt$salt$hash
  if (stored.startsWith("scrypt$")) {
    const parts = stored.split("$");
    if (parts.length !== 3) return { valid: false, needsRehash: false };
    const [, salt, hashHex] = parts;
    const expected = Buffer.from(hashHex, "hex");
    const actual = crypto.scryptSync(password, salt, 64);
    if (expected.length !== actual.length) return { valid: false, needsRehash: false };
    return { valid: crypto.timingSafeEqual(expected, actual), needsRehash: false };
  }

  // Werkzeug scrypt:N:r:p$salt$hex
  if (stored.startsWith("scrypt:")) {
    const parts = stored.split("$");
    if (parts.length !== 3) return { valid: false, needsRehash: false };
    const [, Nraw, rraw, praw] = parts[0].split(":");
    const N = Number(Nraw);
    const r = Number(rraw);
    const p = Number(praw);
    if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) {
      return { valid: false, needsRehash: false };
    }
    const expected = Buffer.from(parts[2], "hex");
    const actual = crypto.scryptSync(password, parts[1], expected.length, {
      N,
      r,
      p,
      maxmem: Math.max(64 * 1024 * 1024, 128 * N * r * 2),
    });
    if (expected.length !== actual.length) return { valid: false, needsRehash: false };
    return { valid: crypto.timingSafeEqual(expected, actual), needsRehash: false };
  }

  // Werkzeug pbkdf2:sha256:iterations$salt$hex
  if (stored.startsWith("pbkdf2:")) {
    const parts = stored.split("$");
    if (parts.length !== 3) return { valid: false, needsRehash: false };
    const methodParts = parts[0].split(":");
    const digest = methodParts[1] || "sha256";
    const iterations = Number(methodParts[2] || 600000);
    if (!Number.isInteger(iterations) || iterations <= 0) return { valid: false, needsRehash: false };
    const expected = Buffer.from(parts[2], "hex");
    const actual = crypto.pbkdf2Sync(password, parts[1], iterations, expected.length, digest);
    if (expected.length !== actual.length) return { valid: false, needsRehash: false };
    return { valid: crypto.timingSafeEqual(expected, actual), needsRehash: true };
  }

  return { valid: false, needsRehash: false };
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function base64UrlDecode(input: string): Buffer {
  const padded = input.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (input.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function signToken(user: { user_id: number; role_name: string }): string {
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + 8 * 3600;
  const jti = crypto.randomUUID().replaceAll("-", "");
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64UrlEncode(
    JSON.stringify({ sub: String(user.user_id), role: user.role_name, jti, iat, exp })
  );
  const signature = base64UrlEncode(
    crypto.createHmac("sha256", JWT_SECRET).update(`${header}.${payload}`).digest()
  );
  return `${header}.${payload}.${signature}`;
}

function verifyToken(token: string): { sub: string; role: string; jti?: string; exp: number } | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expected = base64UrlEncode(
    crypto.createHmac("sha256", JWT_SECRET).update(`${header}.${payload}`).digest()
  );
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const claims = JSON.parse(base64UrlDecode(payload).toString("utf8")) as {
      sub?: unknown;
      role?: unknown;
      jti?: unknown;
      exp?: unknown;
    };
    if (
      typeof claims.sub !== "string" ||
      typeof claims.role !== "string" ||
      typeof claims.exp !== "number" ||
      claims.exp < Math.floor(Date.now() / 1000)
    ) {
      return null;
    }
    return {
      sub: claims.sub,
      role: claims.role,
      jti: typeof claims.jti === "string" ? claims.jti : undefined,
      exp: claims.exp,
    };
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    out[key] = decodeURIComponent(val);
  }
  return out;
}

function isHttpsRequest(req: Request): boolean {
  const proto = req.header("x-forwarded-proto") || "";
  return req.secure || proto.split(",")[0].trim().toLowerCase() === "https";
}

function setAuthCookie(req: Request, res: Response, token: string): void {
  const secure = isHttpsRequest(req);
  const attrs = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    `Max-Age=${8 * 3600}`,
    "HttpOnly",
    secure ? "SameSite=None" : "SameSite=Lax",
  ];
  if (secure) {
    attrs.push("Secure", "Partitioned");
  }
  res.setHeader("Set-Cookie", attrs.join("; "));
}

function clearAuthCookie(req: Request, res: Response): void {
  const secure = isHttpsRequest(req);
  const attrs = [
    `${COOKIE_NAME}=`,
    "Path=/",
    "Max-Age=0",
    "HttpOnly",
    secure ? "SameSite=None" : "SameSite=Lax",
  ];
  if (secure) {
    attrs.push("Secure", "Partitioned");
  }
  res.setHeader("Set-Cookie", attrs.join("; "));
}

function extractRawToken(req: Request): { token: string | null; source: "bearer" | "cookie" | null } {
  const header = req.header("Authorization") || "";
  if (header.startsWith("Bearer ")) {
    return { token: header.slice(7).trim(), source: "bearer" };
  }
  const cookies = parseCookies(req.header("Cookie"));
  if (cookies[COOKIE_NAME]) {
    return { token: cookies[COOKIE_NAME], source: "cookie" };
  }
  return { token: null, source: null };
}

function verifyCookieCsrf(req: Request): boolean {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") {
    return true;
  }
  if (req.header("X-Requested-With") === "XMLHttpRequest") {
    return true;
  }
  const host = (req.header("X-Forwarded-Host") || req.header("Host") || "").split(",")[0].trim();
  const origin = req.header("Origin") || req.header("Referer") || "";
  if (!origin || !host) return false;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

interface AuthedRequest extends Request {
  authUserId?: number;
  authRole?: string;
}

function fail(res: Response, message: string, status = 400): void {
  res.status(status).json({ error: message });
}

function logAudit(
  userId: number | null,
  action: string,
  entityName: string,
  entityId: number | null = null,
  details: string | null = null
): void {
  db.prepare(
    "INSERT INTO audit_logs (user_id, action, entity_name, entity_id, action_details) VALUES (?, ?, ?, ?, ?)"
  ).run(userId, action, entityName, entityId, details);
}

function authRequired(...allowedRoles: string[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    const { token, source } = extractRawToken(req);
    if (!token) {
      fail(res, "Authentication required.", 401);
      return;
    }
    if (source === "cookie" && !verifyCookieCsrf(req)) {
      fail(res, "CSRF validation failed.", 403);
      return;
    }
    const claims = verifyToken(token);
    if (!claims) {
      fail(res, "Invalid or expired token.", 401);
      return;
    }
    const userId = Number(claims.sub);
    if (!Number.isInteger(userId) || userId <= 0) {
      fail(res, "Invalid or expired token.", 401);
      return;
    }
    if (claims.jti) {
      const revoked = db.prepare("SELECT 1 FROM revoked_tokens WHERE jti = ?").get(claims.jti);
      if (revoked) {
        fail(res, "Session has been logged out.", 401);
        return;
      }
    }
    const user = db
      .prepare(
        `SELECT u.user_id, u.is_active, r.role_name
         FROM users u JOIN roles r ON r.role_id = u.role_id
         WHERE u.user_id = ?`
      )
      .get(userId) as { user_id: number; is_active: number; role_name: string } | undefined;

    if (!user || !user.is_active) {
      fail(res, "Account is inactive or not found.", 401);
      return;
    }
    if (allowedRoles.length > 0 && !allowedRoles.includes(user.role_name)) {
      fail(res, "You do not have permission to perform this action.", 403);
      return;
    }
    req.authUserId = user.user_id;
    req.authRole = user.role_name;
    next();
  };
}

function requireJson(req: Request, res: Response, required: string[]): Record<string, unknown> | null {
  const data = req.body as unknown;
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    fail(res, "Request body must be a JSON object.");
    return null;
  }
  const obj = data as Record<string, unknown>;
  const missing = required.filter((key) => obj[key] === undefined || obj[key] === null || obj[key] === "");
  if (missing.length > 0) {
    fail(res, `Missing required field(s): ${missing.join(", ")}`);
    return null;
  }
  return obj;
}

function optStr(val: unknown): string | null {
  if (val === undefined || val === null || val === "") {
    return null;
  }
  return String(val);
}

function parsePositiveInt(val: unknown): number | null {
  const num = Number(val);
  if (!Number.isInteger(num) || num <= 0) return null;
  return num;
}

function isConstraintError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: string }).code;
  const msg = (err as { message?: string }).message || "";
  return code === "ERR_SQLITE_ERROR" && /UNIQUE|CONSTRAINT|FOREIGN KEY|CHECK/i.test(msg);
}

function runInTransaction<T>(fn: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
}

function parseIsoDate(raw: string): { year: number; month: number; day: number; weekday: number } | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(raw)) return null;
  const [y, m, d] = raw.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
    return null;
  }
  const jsDay = dt.getUTCDay();
  const isoWeekday = jsDay === 0 ? 7 : jsDay;
  return { year: y, month: m, day: d, weekday: isoWeekday };
}

function parseTimeHHMM(raw: string): string | null {
  if (!/^\d{2}:\d{2}$/.test(raw)) return null;
  const [hh, mm] = raw.split(":").map(Number);
  if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return null;
  return `${String(hh).padStart(2, "0")}:${String(mm).padStart(2, "0")}:00`;
}

function toCents(val: unknown): number | null {
  const num = Number(val);
  if (!Number.isFinite(num)) return null;
  return Math.round(num * 100);
}

const app = express();
app.use(express.json());

app.get("/", (_req, res) => {
  res.redirect("/login.html");
});

app.use(express.static(path.resolve(process.cwd(), "static")));

app.get("/api/health", (_req, res) => {
  try {
    db.prepare("SELECT 1 AS ok").get();
    res.json({ status: "ok", database: "connected" });
  } catch {
    fail(res, "Database connection failed.", 503);
  }
});

app.get("/api/auth/setup-status", (_req, res) => {
  const row = db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM users u
       JOIN roles r ON r.role_id = u.role_id
       WHERE r.role_name = 'ADMIN'`
    )
    .get() as { cnt: number };
  res.json({ needs_admin_setup: row.cnt === 0 });
});

app.post("/api/auth/bootstrap-admin", (req, res) => {
  const data = requireJson(req, res, ["full_name", "email", "password"]);
  if (!data) return;
  const password = String(data.password);
  if (password.length < 10) {
    fail(res, "Password must contain at least 10 characters.");
    return;
  }
  try {
    const outcome = runInTransaction(() => {
      const existing = db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM users u
           JOIN roles r ON r.role_id = u.role_id
           WHERE r.role_name = 'ADMIN'`
        )
        .get() as { cnt: number };
      if (existing.cnt > 0) {
        return { error: "Initial administrator is already configured.", status: 403 as const };
      }
      const role = db.prepare("SELECT role_id FROM roles WHERE role_name = 'ADMIN'").get() as { role_id: number };
      const ins = db
        .prepare("INSERT INTO users (role_id, full_name, email, password_hash) VALUES (?, ?, ?, ?)")
        .run(
          role.role_id,
          String(data.full_name).trim(),
          String(data.email).trim().toLowerCase(),
          hashPassword(password)
        );
      const userId = Number(ins.lastInsertRowid);
      logAudit(userId, "BOOTSTRAP_ADMIN", "users", userId, "Initial admin created");
      return { user_id: userId };
    });

    if ("error" in outcome && outcome.error) {
      fail(res, outcome.error, outcome.status);
      return;
    }
    res.status(201).json({
      user_id: outcome.user_id,
      message: "Initial admin account created. Please sign in.",
    });
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "That email is already registered.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.post("/api/auth/login", (req, res) => {
  const data = requireJson(req, res, ["email", "password"]);
  if (!data) return;
  const email = String(data.email).trim().toLowerCase();
  const password = String(data.password);

  const user = db
    .prepare(
      `SELECT u.user_id, u.full_name, u.email, u.password_hash, u.is_active, r.role_name
       FROM users u JOIN roles r ON r.role_id = u.role_id
       WHERE LOWER(TRIM(u.email)) = ?`
    )
    .get(email) as
    | {
        user_id: number;
        full_name: string;
        email: string;
        password_hash: string;
        is_active: number;
        role_name: string;
      }
    | undefined;

  if (!user || !user.is_active) {
    fail(res, "Invalid email or password.", 401);
    return;
  }

  const verified = verifyPassword(password, user.password_hash);
  if (!verified.valid) {
    fail(res, "Invalid email or password.", 401);
    return;
  }

  if (verified.needsRehash) {
    db.prepare("UPDATE users SET password_hash = ? WHERE user_id = ?").run(hashPassword(password), user.user_id);
  }

  logAudit(user.user_id, "LOGIN", "users", user.user_id, `Role ${user.role_name} signed in`);

  const token = signToken(user);
  setAuthCookie(req, res, token);
  res.json({
    token,
    user: {
      id: user.user_id,
      user_id: user.user_id,
      full_name: user.full_name,
      email: user.email,
      role: user.role_name,
    },
  });
});

app.post("/api/auth/logout", (req, res) => {
  const { token, source } = extractRawToken(req);
  if (source === "cookie" && !verifyCookieCsrf(req)) {
    fail(res, "CSRF validation failed.", 403);
    return;
  }
  if (token) {
    const claims = verifyToken(token);
    if (claims?.jti) {
      db.prepare("INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)").run(claims.jti, claims.exp);
      const uid = parsePositiveInt(claims.sub);
      if (uid) {
        logAudit(uid, "LOGOUT", "users", uid, "Session logged out");
      }
    }
  }
  clearAuthCookie(req, res);
  res.json({ message: "Logged out successfully." });
});

app.post("/api/auth/register-patient", (req, res) => {
  const data = requireJson(req, res, ["full_name", "email", "password"]);
  if (!data) return;
  const email = String(data.email).trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    fail(res, "Enter a valid email address.");
    return;
  }
  const password = String(data.password);
  if (password.length < 10) {
    fail(res, "Password must contain at least 10 characters.");
    return;
  }
  if (data.confirm_password !== undefined && password !== String(data.confirm_password)) {
    fail(res, "Passwords do not match.");
    return;
  }
  const bloodGroup = optStr(data.blood_group);
  if (bloodGroup && !new Set(["A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"]).has(bloodGroup)) {
    fail(res, "Invalid blood group.");
    return;
  }
  const dob = optStr(data.date_of_birth);
  if (dob) {
    if (!parseIsoDate(dob) || dob > new Date().toISOString().slice(0, 10)) {
      fail(res, "Provide a valid date of birth not in the future.");
      return;
    }
  }

  const patientNumber = "P" + crypto.randomUUID().replaceAll("-", "").slice(0, 10).toUpperCase();
  try {
    const patientId = runInTransaction(() => {
      const role = db.prepare("SELECT role_id FROM roles WHERE role_name = 'PATIENT'").get() as
        | { role_id: number }
        | undefined;
      if (!role) throw new Error("PATIENT role missing");
      const userRes = db
        .prepare("INSERT INTO users (role_id, full_name, email, phone, password_hash) VALUES (?, ?, ?, ?, ?)")
        .run(
          role.role_id,
          String(data.full_name).trim(),
          email,
          optStr(data.phone),
          hashPassword(password)
        );
      const userId = Number(userRes.lastInsertRowid);
      const patientRes = db
        .prepare(
          `INSERT INTO patients
           (user_id, patient_number, date_of_birth, gender, blood_group, address, emergency_contact_name, emergency_contact_phone)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          userId,
          patientNumber,
          dob,
          optStr(data.gender),
          bloodGroup,
          optStr(data.address),
          optStr(data.emergency_contact_name),
          optStr(data.emergency_contact_phone)
        );
      const pid = Number(patientRes.lastInsertRowid);
      logAudit(userId, "REGISTER_PATIENT", "patients", pid, `Registered ${patientNumber}`);
      return pid;
    });

    res.status(201).json({
      patient_id: patientId,
      patient_number: patientNumber,
      message: "Registration successful. Please sign in.",
    });
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "That email or phone number is already registered.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.get("/api/auth/me", authRequired(), (req: AuthedRequest, res) => {
  const user = db
    .prepare(
      `SELECT u.user_id, u.full_name, u.email, u.phone, r.role_name, r.role_name AS role
       FROM users u JOIN roles r ON r.role_id = u.role_id WHERE u.user_id = ?`
    )
    .get(req.authUserId!) as Record<string, unknown> | undefined;
  if (!user) {
    fail(res, "User not found.", 404);
    return;
  }
  if (user.role_name === "PATIENT") {
    user.patient =
      db
        .prepare(
          `SELECT patient_id, patient_number, date_of_birth, gender, blood_group,
                  address, emergency_contact_name, emergency_contact_phone
           FROM patients WHERE user_id = ?`
        )
        .get(req.authUserId!) || null;
  } else if (user.role_name === "DOCTOR") {
    user.doctor =
      db
        .prepare(
          `SELECT doctor_id, specialization, qualification, consultation_fee, is_available
           FROM doctors WHERE user_id = ?`
        )
        .get(req.authUserId!) || null;
  }
  res.json(user);
});

app.get("/api/users", authRequired("ADMIN"), (_req, res) => {
  const rows = db
    .prepare(
      `SELECT u.user_id, u.full_name, u.email, u.phone, u.is_active, u.created_at,
              r.role_name, d.doctor_id, d.specialization
       FROM users u
       JOIN roles r ON r.role_id = u.role_id
       LEFT JOIN doctors d ON d.user_id = u.user_id
       ORDER BY u.created_at DESC, u.user_id DESC`
    )
    .all();
  res.json(rows);
});

app.post("/api/users", authRequired("ADMIN"), (req: AuthedRequest, res) => {
  const data = requireJson(req, res, ["role", "full_name", "email", "password"]);
  if (!data) return;
  const role = String(data.role).toUpperCase();
  if (!ROLES.has(role)) {
    fail(res, "Role must be ADMIN, DOCTOR, PATIENT or RECEPTIONIST.");
    return;
  }
  const password = String(data.password);
  if (password.length < 10) {
    fail(res, "Password must contain at least 10 characters.");
    return;
  }

  try {
    const created = runInTransaction(() => {
      const roleRow = db.prepare("SELECT role_id FROM roles WHERE role_name = ?").get(role) as
        | { role_id: number }
        | undefined;
      if (!roleRow) throw new Error("Role missing");
      const result = db
        .prepare("INSERT INTO users (role_id, full_name, email, phone, password_hash) VALUES (?, ?, ?, ?, ?)")
        .run(
          roleRow.role_id,
          String(data.full_name).trim(),
          String(data.email).trim().toLowerCase(),
          optStr(data.phone),
          hashPassword(password)
        );
      const userId = Number(result.lastInsertRowid);
      let doctorId: number | null = null;
      if (role === "DOCTOR") {
        const fee =
          data.consultation_fee !== undefined && data.consultation_fee !== "" ? Number(data.consultation_fee) : 0;
        if (!Number.isFinite(fee) || fee < 0) {
          throw new Error("INVALID_FEE");
        }
        const spec = String(data.specialization || "General Medicine").trim() || "General Medicine";
        const docRes = db
          .prepare("INSERT INTO doctors (user_id, specialization, qualification, consultation_fee) VALUES (?, ?, ?, ?)")
          .run(userId, spec, optStr(data.qualification), fee);
        doctorId = Number(docRes.lastInsertRowid);
        seedDefaultDoctorSchedules(doctorId);
      }
      logAudit(req.authUserId!, "CREATE_USER", "users", userId, `Created ${role} account`);
      return { user_id: userId, role, doctor_id: doctorId };
    });
    res.status(201).json(created);
  } catch (err) {
    if (err instanceof Error && err.message === "INVALID_FEE") {
      fail(res, "consultation_fee must be a non-negative number.");
      return;
    }
    if (isConstraintError(err)) {
      fail(res, "That email or phone number is already registered.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.patch("/api/users/:user_id/status", authRequired("ADMIN"), (req: AuthedRequest, res) => {
  const userId = parsePositiveInt(req.params.user_id);
  if (!userId) {
    fail(res, "Invalid user_id.");
    return;
  }
  const data = req.body as Record<string, unknown> | undefined;
  if (!data || typeof data.is_active !== "boolean") {
    fail(res, "is_active boolean is required.");
    return;
  }
  if (userId === req.authUserId && !data.is_active) {
    fail(res, "You cannot deactivate your own administrator account.");
    return;
  }
  const result = db
    .prepare("UPDATE users SET is_active = ? WHERE user_id = ?")
    .run(data.is_active ? 1 : 0, userId);
  if (result.changes === 0) {
    fail(res, "User not found.", 404);
    return;
  }
  logAudit(req.authUserId!, "UPDATE_USER_STATUS", "users", userId, `is_active=${data.is_active}`);
  res.json({ user_id: userId, is_active: data.is_active });
});

app.post("/api/patients", authRequired("ADMIN", "RECEPTIONIST"), (req: AuthedRequest, res) => {
  const data = requireJson(req, res, ["full_name", "email", "password"]);
  if (!data) return;
  const password = String(data.password);
  if (password.length < 10) {
    fail(res, "Password must contain at least 10 characters.");
    return;
  }
  const patientNumber = optStr(data.patient_number)?.trim() ||
    "P" + crypto.randomUUID().replaceAll("-", "").slice(0, 10).toUpperCase();

  try {
    const created = runInTransaction(() => {
      const role = db.prepare("SELECT role_id FROM roles WHERE role_name = 'PATIENT'").get() as {
        role_id: number;
      };
      const userRes = db
        .prepare("INSERT INTO users (role_id, full_name, email, phone, password_hash) VALUES (?, ?, ?, ?, ?)")
        .run(
          role.role_id,
          String(data.full_name).trim(),
          String(data.email).trim().toLowerCase(),
          optStr(data.phone),
          hashPassword(password)
        );
      const userId = Number(userRes.lastInsertRowid);
      const patientRes = db
        .prepare(
          `INSERT INTO patients
           (user_id, patient_number, date_of_birth, gender, blood_group, address, emergency_contact_name, emergency_contact_phone)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          userId,
          patientNumber,
          optStr(data.date_of_birth),
          optStr(data.gender),
          optStr(data.blood_group),
          optStr(data.address),
          optStr(data.emergency_contact_name),
          optStr(data.emergency_contact_phone)
        );
      const pid = Number(patientRes.lastInsertRowid);
      logAudit(req.authUserId!, "CREATE_PATIENT", "patients", pid, `Created ${patientNumber}`);
      return { patient_id: pid, user_id: userId, patient_number: patientNumber };
    });
    res.status(201).json(created);
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "Email, phone number, or patient number is already registered.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.get("/api/patients", authRequired("ADMIN", "DOCTOR", "RECEPTIONIST"), (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q.trim().toLowerCase() : "";
  const base = `
    SELECT p.patient_id, p.patient_number, u.full_name, u.email, u.phone,
           p.date_of_birth, p.gender, p.blood_group, p.address,
           p.emergency_contact_name, p.emergency_contact_phone
    FROM patients p JOIN users u ON u.user_id = p.user_id
  `;
  if (q) {
    const like = `%${q}%`;
    const rows = db
      .prepare(
        `${base}
         WHERE LOWER(u.full_name) LIKE ?
            OR LOWER(u.email) LIKE ?
            OR LOWER(p.patient_number) LIKE ?
            OR LOWER(COALESCE(u.phone, '')) LIKE ?
         ORDER BY u.full_name`
      )
      .all(like, like, like, like);
    res.json(rows);
    return;
  }
  res.json(db.prepare(`${base} ORDER BY u.full_name`).all());
});

app.get("/api/doctors", authRequired(), (_req, res) => {
  const rows = db
    .prepare(
      `SELECT d.doctor_id, u.full_name, d.specialization,
              d.qualification, d.consultation_fee, d.is_available
       FROM doctors d JOIN users u ON u.user_id = d.user_id
       WHERE u.is_active = 1 ORDER BY u.full_name`
    )
    .all();
  res.json(rows);
});

app.get("/api/doctors/:doctor_id/slots", authRequired(), (req, res) => {
  const doctorId = parsePositiveInt(req.params.doctor_id);
  if (!doctorId) {
    fail(res, "Invalid doctor_id.");
    return;
  }
  const rawDate = typeof req.query.date === "string" ? req.query.date.trim() : "";
  const parsedDate = parseIsoDate(rawDate);
  if (!parsedDate) {
    fail(res, "Query parameter date (YYYY-MM-DD) is required.");
    return;
  }

  const doc = db
    .prepare(
      `SELECT d.doctor_id, d.is_available
       FROM doctors d JOIN users u ON u.user_id = d.user_id
       WHERE d.doctor_id = ? AND u.is_active = 1`
    )
    .get(doctorId) as { doctor_id: number; is_available: number } | undefined;

  if (!doc || !doc.is_available) {
    res.json({ doctor_id: doctorId, date: rawDate, slots: [] });
    return;
  }

  const windows = db
    .prepare(
      `SELECT start_time, end_time, slot_minutes
       FROM doctor_schedules
       WHERE doctor_id = ? AND day_of_week = ? AND is_active = 1
       ORDER BY start_time`
    )
    .all(doctorId, parsedDate.weekday) as Array<{
    start_time: string;
    end_time: string;
    slot_minutes: number;
  }>;

  const booked = db
    .prepare(
      `SELECT start_time, end_time
       FROM appointments
       WHERE doctor_id = ? AND appointment_date = ? AND status IN ('SCHEDULED', 'CONFIRMED')`
    )
    .all(doctorId, rawDate) as Array<{ start_time: string; end_time: string }>;

  const toMins = (t: string): number => {
    const [hh, mm] = t.split(":").map(Number);
    return hh * 60 + mm;
  };
  const fmtMins = (m: number): string =>
    `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;

  const now = new Date();
  const todayStr = now.toISOString().slice(0, 10);
  const isToday = rawDate === todayStr;
  const isPastDay = rawDate < todayStr;
  const nowMins = now.getHours() * 60 + now.getMinutes();
  const bookedRanges = booked.map((b) => [toMins(b.start_time), toMins(b.end_time)] as const);

  const slots: Array<{ start_time: string; end_time: string; available: boolean }> = [];
  for (const w of windows) {
    let curM = toMins(w.start_time);
    const endM = toMins(w.end_time);
    const step = Number(w.slot_minutes || 30);
    while (curM + step <= endM) {
      const sM = curM;
      const eM = curM + step;
      const overlaps = bookedRanges.some(([bStart, bEnd]) => sM < bEnd && eM > bStart);
      const past = isPastDay || (isToday && sM <= nowMins);
      slots.push({
        start_time: fmtMins(sM),
        end_time: fmtMins(eM),
        available: !overlaps && !past,
      });
      curM += step;
    }
  }
  res.json({ doctor_id: doctorId, date: rawDate, slots });
});

app.post("/api/doctors", authRequired("ADMIN"), (req: AuthedRequest, res) => {
  const data = requireJson(req, res, ["user_id", "specialization"]);
  if (!data) return;
  const userId = parsePositiveInt(data.user_id);
  if (!userId) {
    fail(res, "user_id must belong to a DOCTOR user.");
    return;
  }
  const fee = data.consultation_fee !== undefined && data.consultation_fee !== "" ? Number(data.consultation_fee) : 0;
  if (!Number.isFinite(fee) || fee < 0) {
    fail(res, "consultation_fee must be a non-negative number.");
    return;
  }

  try {
    const docUser = db
      .prepare(
        `SELECT u.user_id FROM users u JOIN roles r ON r.role_id = u.role_id
         WHERE u.user_id = ? AND r.role_name = 'DOCTOR'`
      )
      .get(userId);
    if (!docUser) {
      fail(res, "user_id must belong to a DOCTOR user.");
      return;
    }
    const result = db
      .prepare("INSERT INTO doctors (user_id, specialization, qualification, consultation_fee) VALUES (?, ?, ?, ?)")
      .run(userId, String(data.specialization).trim(), optStr(data.qualification), fee);
    const doctorId = Number(result.lastInsertRowid);
    seedDefaultDoctorSchedules(doctorId);
    logAudit(req.authUserId!, "CREATE_DOCTOR", "doctors", doctorId, "Doctor profile created");
    res.status(201).json({ doctor_id: doctorId });
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "Doctor profile already exists for this user.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.patch("/api/doctors/:doctor_id/availability", authRequired("ADMIN"), (req: AuthedRequest, res) => {
  const doctorId = parsePositiveInt(req.params.doctor_id);
  if (!doctorId) {
    fail(res, "Invalid doctor_id.");
    return;
  }
  const data = req.body as Record<string, unknown> | undefined;
  if (!data || typeof data.is_available !== "boolean") {
    fail(res, "is_available boolean is required.");
    return;
  }
  const result = db
    .prepare("UPDATE doctors SET is_available = ? WHERE doctor_id = ?")
    .run(data.is_available ? 1 : 0, doctorId);
  if (result.changes === 0) {
    fail(res, "Doctor not found.", 404);
    return;
  }
  logAudit(req.authUserId!, "UPDATE_DOCTOR_AVAILABILITY", "doctors", doctorId, `is_available=${data.is_available}`);
  res.json({ doctor_id: doctorId, is_available: data.is_available });
});

app.get("/api/doctor-schedules", authRequired(), (req, res) => {
  const doctorId = req.query.doctor_id ? parsePositiveInt(req.query.doctor_id) : null;
  const base = `
    SELECT ds.schedule_id, ds.doctor_id, u.full_name AS doctor_name, d.specialization,
           ds.day_of_week, ds.start_time, ds.end_time, ds.slot_minutes, ds.is_active
    FROM doctor_schedules ds
    JOIN doctors d ON d.doctor_id = ds.doctor_id
    JOIN users u ON u.user_id = d.user_id
    WHERE ds.is_active = 1
  `;
  if (doctorId) {
    res.json(db.prepare(`${base} AND ds.doctor_id = ? ORDER BY ds.day_of_week, ds.start_time`).all(doctorId));
    return;
  }
  res.json(db.prepare(`${base} ORDER BY u.full_name, ds.day_of_week, ds.start_time`).all());
});

app.post("/api/doctor-schedules", authRequired("ADMIN", "DOCTOR"), (req: AuthedRequest, res) => {
  const data = requireJson(req, res, ["doctor_id", "day_of_week", "start_time", "end_time"]);
  if (!data) return;
  const doctorId = parsePositiveInt(data.doctor_id);
  const dayOfWeek = Number(data.day_of_week);
  const slotMinutes = data.slot_minutes !== undefined && data.slot_minutes !== "" ? Number(data.slot_minutes) : 30;
  const start = parseTimeHHMM(String(data.start_time));
  const end = parseTimeHHMM(String(data.end_time));
  if (!doctorId || !Number.isInteger(dayOfWeek) || dayOfWeek < 1 || dayOfWeek > 7 || !start || !end) {
    fail(res, "Provide valid doctor_id, day_of_week (1-7), and HH:MM times.");
    return;
  }
  if (end <= start) {
    fail(res, "end_time must be later than start_time.");
    return;
  }
  if (!Number.isInteger(slotMinutes) || slotMinutes < 5 || slotMinutes > 240) {
    fail(res, "slot_minutes must be between 5 and 240.");
    return;
  }
  if (req.authRole === "DOCTOR") {
    const own = db.prepare("SELECT doctor_id FROM doctors WHERE user_id = ?").get(req.authUserId!) as
      | { doctor_id: number }
      | undefined;
    if (!own || own.doctor_id !== doctorId) {
      fail(res, "Doctors can only manage their own schedules.", 403);
      return;
    }
  }
  try {
    const result = db
      .prepare(
        "INSERT INTO doctor_schedules (doctor_id, day_of_week, start_time, end_time, slot_minutes) VALUES (?, ?, ?, ?, ?)"
      )
      .run(doctorId, dayOfWeek, start, end, slotMinutes);
    const scheduleId = Number(result.lastInsertRowid);
    logAudit(req.authUserId!, "CREATE_SCHEDULE", "doctor_schedules", scheduleId, `Doctor ${doctorId}`);
    res.status(201).json({ schedule_id: scheduleId });
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "Schedule slot already exists or doctor not found.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.post("/api/appointments", authRequired("ADMIN", "RECEPTIONIST", "PATIENT"), (req: AuthedRequest, res) => {
  const required = ["doctor_id", "appointment_date", "start_time", "end_time"];
  if (req.authRole !== "PATIENT") {
    required.push("patient_id");
  }
  const data = requireJson(req, res, required);
  if (!data) return;

  const doctorId = parsePositiveInt(data.doctor_id);
  const parsedDate = parseIsoDate(String(data.appointment_date));
  const start = parseTimeHHMM(String(data.start_time));
  const end = parseTimeHHMM(String(data.end_time));

  if (!doctorId || !parsedDate || !start || !end) {
    fail(res, "Use valid integer IDs, YYYY-MM-DD for date, and HH:MM for times.");
    return;
  }
  if (end <= start) {
    fail(res, "end_time must be later than start_time.");
    return;
  }
  const todayStr = new Date().toISOString().slice(0, 10);
  if (String(data.appointment_date) < todayStr) {
    fail(res, "Appointments cannot be booked in the past.");
    return;
  }

  try {
    const outcome = runInTransaction(() => {
      let patientId: number | null = null;
      if (req.authRole === "PATIENT") {
        const own = db.prepare("SELECT patient_id FROM patients WHERE user_id = ?").get(req.authUserId!) as
          | { patient_id: number }
          | undefined;
        if (!own) {
          return { error: "Patient profile not found.", status: 403 as const };
        }
        if (data.patient_id !== undefined && data.patient_id !== null && data.patient_id !== "") {
          const requestedPid = parsePositiveInt(data.patient_id);
          if (requestedPid !== own.patient_id) {
            return { error: "Patients may book appointments only for themselves.", status: 403 as const };
          }
        }
        patientId = own.patient_id;
      } else {
        patientId = parsePositiveInt(data.patient_id);
        if (!patientId) {
          return { error: "Valid patient_id is required.", status: 400 as const };
        }
      }

      const doc = db.prepare("SELECT doctor_id FROM doctors WHERE doctor_id = ? AND is_available = 1").get(doctorId);
      if (!doc) {
        return { error: "Doctor not found or unavailable.", status: 404 as const };
      }
      const sched = db
        .prepare(
          `SELECT schedule_id FROM doctor_schedules
           WHERE doctor_id = ? AND day_of_week = ? AND is_active = 1
             AND start_time <= ? AND end_time >= ?
           LIMIT 1`
        )
        .get(doctorId, parsedDate.weekday, start, end);
      if (!sched) {
        return { error: "Requested time is outside the doctor's schedule.", status: 400 as const };
      }
      const docConflict = db
        .prepare(
          `SELECT appointment_id FROM appointments
           WHERE doctor_id = ? AND appointment_date = ?
             AND status IN ('SCHEDULED', 'CONFIRMED')
             AND start_time < ? AND end_time > ?`
        )
        .get(doctorId, String(data.appointment_date), end, start);
      if (docConflict) {
        return { error: "Doctor already has an appointment during this time.", status: 400 as const };
      }
      const patConflict = db
        .prepare(
          `SELECT appointment_id FROM appointments
           WHERE patient_id = ? AND appointment_date = ?
             AND status IN ('SCHEDULED', 'CONFIRMED')
             AND start_time < ? AND end_time > ?`
        )
        .get(patientId, String(data.appointment_date), end, start);
      if (patConflict) {
        return { error: "Patient already has an appointment during this time.", status: 400 as const };
      }
      const ins = db
        .prepare(
          `INSERT INTO appointments
           (patient_id, doctor_id, booked_by_user_id, appointment_date, start_time, end_time, reason)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          patientId,
          doctorId,
          req.authUserId!,
          String(data.appointment_date),
          start,
          end,
          optStr(data.reason)
        );
      const appointmentId = Number(ins.lastInsertRowid);
      logAudit(req.authUserId!, "BOOK_APPOINTMENT", "appointments", appointmentId, `Doctor ${doctorId}`);
      return { appointment_id: appointmentId };
    });

    if ("error" in outcome && outcome.error) {
      fail(res, outcome.error, outcome.status);
      return;
    }
    res.status(201).json({ appointment_id: outcome.appointment_id, status: "SCHEDULED" });
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "Appointment slot conflict or invalid patient/doctor reference.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.get("/api/appointments", authRequired(), (req: AuthedRequest, res) => {
  const base = `
    SELECT a.appointment_id, a.appointment_date, a.start_time, a.end_time, a.status, a.reason,
           p.patient_id, p.patient_number, pu.full_name AS patient_name,
           d.doctor_id, du.full_name AS doctor_name, d.specialization
    FROM appointments a
    JOIN patients p ON p.patient_id = a.patient_id
    JOIN users pu ON pu.user_id = p.user_id
    JOIN doctors d ON d.doctor_id = a.doctor_id
    JOIN users du ON du.user_id = d.user_id
  `;
  if (req.authRole === "PATIENT") {
    const row = db.prepare("SELECT patient_id FROM patients WHERE user_id = ?").get(req.authUserId!) as
      | { patient_id: number }
      | undefined;
    if (!row) {
      res.json([]);
      return;
    }
    res.json(
      db.prepare(`${base} WHERE a.patient_id = ? ORDER BY a.appointment_date DESC, a.start_time DESC`).all(row.patient_id)
    );
    return;
  }
  if (req.authRole === "DOCTOR") {
    const row = db.prepare("SELECT doctor_id FROM doctors WHERE user_id = ?").get(req.authUserId!) as
      | { doctor_id: number }
      | undefined;
    if (!row) {
      res.json([]);
      return;
    }
    res.json(
      db.prepare(`${base} WHERE a.doctor_id = ? ORDER BY a.appointment_date DESC, a.start_time DESC`).all(row.doctor_id)
    );
    return;
  }
  res.json(db.prepare(`${base} ORDER BY a.appointment_date DESC, a.start_time DESC`).all());
});

app.patch(
  "/api/appointments/:appointment_id/status",
  authRequired("ADMIN", "DOCTOR", "RECEPTIONIST", "PATIENT"),
  (req: AuthedRequest, res) => {
    const appointmentId = parsePositiveInt(req.params.appointment_id);
    if (!appointmentId) {
      fail(res, "Invalid appointment_id.");
      return;
    }
    const data = requireJson(req, res, ["status"]);
    if (!data) return;
    const status = String(data.status).toUpperCase();
    if (!APPOINTMENT_STATUSES.has(status)) {
      fail(res, "Invalid appointment status.");
      return;
    }

    let changes = 0;
    if (req.authRole === "PATIENT") {
      if (status !== "CANCELLED") {
        fail(res, "Patients can only cancel their own appointments.", 403);
        return;
      }
      const own = db.prepare("SELECT patient_id FROM patients WHERE user_id = ?").get(req.authUserId!) as
        | { patient_id: number }
        | undefined;
      if (!own) {
        fail(res, "Patient profile not found.", 403);
        return;
      }
      const r = db
        .prepare(
          `UPDATE appointments SET status = ?
           WHERE appointment_id = ? AND patient_id = ? AND status IN ('SCHEDULED', 'CONFIRMED')`
        )
        .run(status, appointmentId, own.patient_id);
      changes = Number(r.changes);
    } else {
      const r = db.prepare("UPDATE appointments SET status = ? WHERE appointment_id = ?").run(status, appointmentId);
      changes = Number(r.changes);
    }

    if (changes === 0) {
      fail(res, "Appointment not found or cannot be updated.", 404);
      return;
    }
    logAudit(req.authUserId!, "UPDATE_APPOINTMENT", "appointments", appointmentId, `status=${status}`);
    res.json({ appointment_id: appointmentId, status });
  }
);

app.post("/api/medical-records", authRequired("DOCTOR"), (req: AuthedRequest, res) => {
  const data = requireJson(req, res, ["patient_id", "diagnosis"]);
  if (!data) return;
  const patientId = parsePositiveInt(data.patient_id);
  const appointmentId =
    data.appointment_id !== undefined && data.appointment_id !== null && data.appointment_id !== ""
      ? parsePositiveInt(data.appointment_id)
      : null;
  if (!patientId || (data.appointment_id && !appointmentId)) {
    fail(res, "Valid patient_id (and optional appointment_id) required.");
    return;
  }
  const doctor = db.prepare("SELECT doctor_id FROM doctors WHERE user_id = ?").get(req.authUserId!) as
    | { doctor_id: number }
    | undefined;
  if (!doctor) {
    fail(res, "Doctor profile not found.", 403);
    return;
  }

  try {
    const result = db
      .prepare(
        `INSERT INTO medical_records
         (patient_id, doctor_id, appointment_id, symptoms, diagnosis, treatment_notes, allergies, follow_up_date)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        patientId,
        doctor.doctor_id,
        appointmentId,
        optStr(data.symptoms),
        String(data.diagnosis),
        optStr(data.treatment_notes),
        optStr(data.allergies),
        optStr(data.follow_up_date)
      );
    const recordId = Number(result.lastInsertRowid);
    logAudit(req.authUserId!, "CREATE_MEDICAL_RECORD", "medical_records", recordId, `Patient ${patientId}`);
    res.status(201).json({ record_id: recordId });
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "Invalid patient_id or appointment_id reference.", 400);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.get("/api/medical-records", authRequired("ADMIN", "DOCTOR", "PATIENT"), (req: AuthedRequest, res) => {
  const query = `
    SELECT mr.record_id, mr.patient_id, pu.full_name AS patient_name, p.patient_number,
           mr.doctor_id, du.full_name AS doctor_name, mr.appointment_id,
           mr.recorded_at, mr.symptoms, mr.diagnosis, mr.treatment_notes,
           mr.allergies, mr.follow_up_date
    FROM medical_records mr
    JOIN patients p ON p.patient_id = mr.patient_id
    JOIN users pu ON pu.user_id = p.user_id
    JOIN doctors d ON d.doctor_id = mr.doctor_id
    JOIN users du ON du.user_id = d.user_id
  `;
  if (req.authRole === "PATIENT") {
    const p = db.prepare("SELECT patient_id FROM patients WHERE user_id = ?").get(req.authUserId!) as
      | { patient_id: number }
      | undefined;
    if (!p) {
      res.json([]);
      return;
    }
    res.json(db.prepare(`${query} WHERE mr.patient_id = ? ORDER BY mr.recorded_at DESC`).all(p.patient_id));
    return;
  }
  if (req.authRole === "DOCTOR") {
    const d = db.prepare("SELECT doctor_id FROM doctors WHERE user_id = ?").get(req.authUserId!) as
      | { doctor_id: number }
      | undefined;
    if (!d) {
      res.json([]);
      return;
    }
    res.json(db.prepare(`${query} WHERE mr.doctor_id = ? ORDER BY mr.recorded_at DESC`).all(d.doctor_id));
    return;
  }
  res.json(db.prepare(`${query} ORDER BY mr.recorded_at DESC`).all());
});

app.post("/api/prescriptions", authRequired("DOCTOR"), (req: AuthedRequest, res) => {
  const data = requireJson(req, res, ["record_id", "items"]);
  if (!data) return;
  const recordId = parsePositiveInt(data.record_id);
  if (!recordId) {
    fail(res, "Valid record_id is required.");
    return;
  }
  if (!Array.isArray(data.items) || data.items.length === 0) {
    fail(res, "items must be a non-empty array.");
    return;
  }
  for (const item of data.items) {
    if (!item || typeof item !== "object" || !(item as Record<string, unknown>).medicine_name) {
      fail(res, "Every prescription item needs medicine_name.");
      return;
    }
  }

  const record = db
    .prepare(
      `SELECT mr.record_id FROM medical_records mr
       JOIN doctors d ON d.doctor_id = mr.doctor_id
       WHERE mr.record_id = ? AND d.user_id = ?`
    )
    .get(recordId, req.authUserId!);
  if (!record) {
    fail(res, "Medical record not found for this doctor.", 404);
    return;
  }

  const prescriptionId = runInTransaction(() => {
    const ins = db
      .prepare("INSERT INTO prescriptions (record_id, instructions) VALUES (?, ?)")
      .run(recordId, optStr(data.instructions));
    const pid = Number(ins.lastInsertRowid);
    const itemStmt = db.prepare(
      `INSERT INTO prescription_items
       (prescription_id, medicine_name, dosage, frequency, duration, quantity, notes)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    for (const raw of data.items as Array<Record<string, unknown>>) {
      itemStmt.run(
        pid,
        String(raw.medicine_name),
        optStr(raw.dosage),
        optStr(raw.frequency),
        optStr(raw.duration),
        raw.quantity !== undefined && raw.quantity !== "" ? Number(raw.quantity) : null,
        optStr(raw.notes)
      );
    }
    logAudit(req.authUserId!, "CREATE_PRESCRIPTION", "prescriptions", pid, `Record ${recordId}`);
    return pid;
  });

  res.status(201).json({ prescription_id: prescriptionId });
});

app.get("/api/prescriptions", authRequired("ADMIN", "DOCTOR", "PATIENT"), (req: AuthedRequest, res) => {
  const query = `
    SELECT pr.prescription_id, pr.record_id, pr.prescribed_at, pr.instructions,
           mr.patient_id, pu.full_name AS patient_name, p.patient_number,
           mr.doctor_id, du.full_name AS doctor_name, mr.diagnosis
    FROM prescriptions pr
    JOIN medical_records mr ON mr.record_id = pr.record_id
    JOIN patients p ON p.patient_id = mr.patient_id
    JOIN users pu ON pu.user_id = p.user_id
    JOIN doctors d ON d.doctor_id = mr.doctor_id
    JOIN users du ON du.user_id = d.user_id
  `;
  let prescriptions: Array<Record<string, unknown>> = [];
  if (req.authRole === "PATIENT") {
    const row = db.prepare("SELECT patient_id FROM patients WHERE user_id = ?").get(req.authUserId!) as
      | { patient_id: number }
      | undefined;
    if (!row) {
      res.json([]);
      return;
    }
    prescriptions = db
      .prepare(`${query} WHERE mr.patient_id = ? ORDER BY pr.prescribed_at DESC`)
      .all(row.patient_id) as Array<Record<string, unknown>>;
  } else if (req.authRole === "DOCTOR") {
    const row = db.prepare("SELECT doctor_id FROM doctors WHERE user_id = ?").get(req.authUserId!) as
      | { doctor_id: number }
      | undefined;
    if (!row) {
      res.json([]);
      return;
    }
    prescriptions = db
      .prepare(`${query} WHERE mr.doctor_id = ? ORDER BY pr.prescribed_at DESC`)
      .all(row.doctor_id) as Array<Record<string, unknown>>;
  } else {
    prescriptions = db.prepare(`${query} ORDER BY pr.prescribed_at DESC`).all() as Array<Record<string, unknown>>;
  }

  const itemStmt = db.prepare(
    `SELECT prescription_item_id, medicine_name, dosage, frequency, duration, quantity, notes
     FROM prescription_items WHERE prescription_id = ?`
  );
  for (const pr of prescriptions) {
    pr.items = itemStmt.all(Number(pr.prescription_id));
  }
  res.json(prescriptions);
});

app.get("/api/invoices", authRequired("ADMIN", "RECEPTIONIST", "PATIENT"), (req: AuthedRequest, res) => {
  const query = `
    SELECT i.invoice_id, i.patient_id, pu.full_name AS patient_name, p.patient_number,
           i.appointment_id, i.invoice_number, i.invoice_date, i.due_date,
           i.subtotal, i.discount, i.tax, i.total_amount, i.status, i.created_at,
           COALESCE((SELECT SUM(pm.amount) FROM payments pm WHERE pm.invoice_id = i.invoice_id AND pm.status = 'SUCCESS'), 0) AS paid_amount
    FROM invoices i
    JOIN patients p ON p.patient_id = i.patient_id
    JOIN users pu ON pu.user_id = p.user_id
  `;
  let rows: Array<Record<string, unknown>> = [];
  if (req.authRole === "PATIENT") {
    const row = db.prepare("SELECT patient_id FROM patients WHERE user_id = ?").get(req.authUserId!) as
      | { patient_id: number }
      | undefined;
    if (!row) {
      res.json([]);
      return;
    }
    rows = db
      .prepare(`${query} WHERE i.patient_id = ? ORDER BY i.invoice_date DESC, i.invoice_id DESC`)
      .all(row.patient_id) as Array<Record<string, unknown>>;
  } else {
    rows = db.prepare(`${query} ORDER BY i.invoice_date DESC, i.invoice_id DESC`).all() as Array<
      Record<string, unknown>
    >;
  }
  for (const row of rows) {
    const totalCents = Math.round(Number(row.total_amount) * 100);
    const paidCents = Math.round(Number(row.paid_amount) * 100);
    row.balance_due = (totalCents - paidCents) / 100;
  }
  res.json(rows);
});

app.post("/api/invoices", authRequired("ADMIN", "RECEPTIONIST"), (req: AuthedRequest, res) => {
  const data = requireJson(req, res, ["patient_id", "invoice_date"]);
  if (!data) return;
  const patientId = parsePositiveInt(data.patient_id);
  const appointmentId =
    data.appointment_id !== undefined && data.appointment_id !== null && data.appointment_id !== ""
      ? parsePositiveInt(data.appointment_id)
      : null;
  if (!patientId || (data.appointment_id && !appointmentId)) {
    fail(res, "Valid patient_id is required.");
    return;
  }

  const discountCents = data.discount !== undefined && data.discount !== "" ? toCents(data.discount) : 0;
  const taxCents = data.tax !== undefined && data.tax !== "" ? toCents(data.tax) : 0;
  let subtotalCents: number | null = null;
  let totalCents: number | null = null;

  if (discountCents === null || taxCents === null) {
    fail(res, "Invoice amounts must be numeric.");
    return;
  }

  if (data.subtotal !== undefined && data.subtotal !== "") {
    subtotalCents = toCents(data.subtotal);
    if (subtotalCents === null) {
      fail(res, "Invoice amounts must be numeric.");
      return;
    }
    totalCents = subtotalCents - discountCents + taxCents;
  } else if (data.total_amount !== undefined && data.total_amount !== "") {
    totalCents = toCents(data.total_amount);
    if (totalCents === null) {
      fail(res, "Invoice amounts must be numeric.");
      return;
    }
    subtotalCents = totalCents + discountCents - taxCents;
  } else {
    fail(res, "Provide subtotal or total_amount.");
    return;
  }

  if (Math.min(totalCents, subtotalCents, discountCents, taxCents) < 0 || discountCents > subtotalCents) {
    fail(res, "Invoice amounts are invalid.");
    return;
  }

  const invoiceNumber =
    optStr(data.invoice_number)?.trim() || "INV-" + crypto.randomUUID().replaceAll("-", "").slice(0, 8).toUpperCase();

  try {
    const result = db
      .prepare(
        `INSERT INTO invoices
         (patient_id, appointment_id, invoice_number, invoice_date, due_date, subtotal, discount, tax, total_amount)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        patientId,
        appointmentId,
        invoiceNumber,
        String(data.invoice_date),
        optStr(data.due_date),
        subtotalCents / 100,
        discountCents / 100,
        taxCents / 100,
        totalCents / 100
      );
    const invoiceId = Number(result.lastInsertRowid);
    logAudit(req.authUserId!, "CREATE_INVOICE", "invoices", invoiceId, invoiceNumber);
    res
      .status(201)
      .json({ invoice_id: invoiceId, invoice_number: invoiceNumber, total_amount: totalCents / 100, status: "UNPAID" });
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "Duplicate invoice number or invalid patient/appointment reference.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.get("/api/payments", authRequired("ADMIN", "RECEPTIONIST", "PATIENT"), (req: AuthedRequest, res) => {
  const query = `
    SELECT pm.payment_id, pm.invoice_id, i.invoice_number, pm.amount, pm.payment_date,
           pm.payment_method, pm.transaction_reference, pm.status,
           pu.full_name AS patient_name
    FROM payments pm
    JOIN invoices i ON i.invoice_id = pm.invoice_id
    JOIN patients p ON p.patient_id = i.patient_id
    JOIN users pu ON pu.user_id = p.user_id
  `;
  if (req.authRole === "PATIENT") {
    const row = db.prepare("SELECT patient_id FROM patients WHERE user_id = ?").get(req.authUserId!) as
      | { patient_id: number }
      | undefined;
    if (!row) {
      res.json([]);
      return;
    }
    res.json(db.prepare(`${query} WHERE i.patient_id = ? ORDER BY pm.payment_date DESC`).all(row.patient_id));
    return;
  }
  res.json(db.prepare(`${query} ORDER BY pm.payment_date DESC`).all());
});

app.post("/api/invoices/:invoice_id/payments", authRequired("ADMIN", "RECEPTIONIST"), (req: AuthedRequest, res) => {
  const invoiceId = parsePositiveInt(req.params.invoice_id);
  if (!invoiceId) {
    fail(res, "Invalid invoice_id.");
    return;
  }
  const data = requireJson(req, res, ["amount", "payment_method"]);
  if (!data) return;
  const amountCents = toCents(data.amount);
  if (amountCents === null) {
    fail(res, "Payment amount must be numeric.");
    return;
  }
  if (amountCents <= 0) {
    fail(res, "Payment amount must be greater than zero.");
    return;
  }
  const method = String(data.payment_method).toUpperCase();
  if (!PAYMENT_METHODS.has(method)) {
    fail(res, "Invalid payment method.");
    return;
  }

  try {
    const outcome = runInTransaction(() => {
      const invoice = db
        .prepare("SELECT total_amount, status FROM invoices WHERE invoice_id = ?")
        .get(invoiceId) as { total_amount: number; status: string } | undefined;
      if (!invoice) {
        return { error: "Invoice not found.", status: 404 as const };
      }
      if (invoice.status === "VOID") {
        return { error: "Cannot record payment for a void invoice.", status: 400 as const };
      }
      const paidRow = db
        .prepare("SELECT COALESCE(SUM(amount), 0) AS paid FROM payments WHERE invoice_id = ? AND status = 'SUCCESS'")
        .get(invoiceId) as { paid: number };
      const paidCents = Math.round(paidRow.paid * 100);
      const totalCents = Math.round(invoice.total_amount * 100);
      if (paidCents + amountCents > totalCents) {
        return { error: "Payment exceeds the outstanding invoice balance.", status: 400 as const };
      }

      const payRes = db
        .prepare(
          `INSERT INTO payments (invoice_id, amount, payment_method, transaction_reference, status, received_by_user_id)
           VALUES (?, ?, ?, ?, 'SUCCESS', ?)`
        )
        .run(invoiceId, amountCents / 100, method, optStr(data.transaction_reference), req.authUserId!);
      const paymentId = Number(payRes.lastInsertRowid);
      const newStatus = paidCents + amountCents === totalCents ? "PAID" : "PARTIALLY_PAID";
      db.prepare("UPDATE invoices SET status = ? WHERE invoice_id = ?").run(newStatus, invoiceId);
      logAudit(
        req.authUserId!,
        "RECORD_PAYMENT",
        "payments",
        paymentId,
        `Invoice ${invoiceId}, amount ${(amountCents / 100).toFixed(2)}`
      );
      return { payment_id: paymentId, invoice_status: newStatus };
    });

    if ("error" in outcome && outcome.error) {
      fail(res, outcome.error, outcome.status);
      return;
    }
    res.status(201).json(outcome);
  } catch (err) {
    if (isConstraintError(err)) {
      fail(res, "Duplicate transaction reference.", 409);
      return;
    }
    fail(res, "Unexpected server error.", 500);
  }
});

app.get("/api/reports/summary", authRequired("ADMIN"), (_req, res) => {
  const roleRows = db
    .prepare(
      `SELECT r.role_name, COUNT(*) AS count
       FROM users u JOIN roles r ON r.role_id = u.role_id
       GROUP BY r.role_name`
    )
    .all() as Array<{ role_name: string; count: number }>;
  const usersByRole: Record<string, number> = {};
  for (const r of roleRows) usersByRole[r.role_name] = r.count;

  const apptRows = db
    .prepare("SELECT status, COUNT(*) AS count FROM appointments GROUP BY status")
    .all() as Array<{ status: string; count: number }>;
  const appointmentsByStatus: Record<string, number> = {};
  for (const a of apptRows) appointmentsByStatus[a.status] = a.count;

  const billing = db
    .prepare(
      `SELECT COUNT(*) AS invoice_count, COALESCE(SUM(total_amount), 0) AS total_billed
       FROM invoices WHERE status <> 'VOID'`
    )
    .get() as { invoice_count: number; total_billed: number };
  const collected = db
    .prepare("SELECT COALESCE(SUM(amount), 0) AS total_collected FROM payments WHERE status = 'SUCCESS'")
    .get() as { total_collected: number };

  const totalBilledCents = Math.round(billing.total_billed * 100);
  const totalCollectedCents = Math.round(collected.total_collected * 100);

  const recentAudits = db
    .prepare(
      `SELECT a.audit_id, a.action, a.entity_name, a.entity_id, a.action_details, a.created_at,
              u.full_name AS actor_name
       FROM audit_logs a
       LEFT JOIN users u ON u.user_id = a.user_id
       ORDER BY a.created_at DESC, a.audit_id DESC
       LIMIT 20`
    )
    .all();

  res.json({
    users_by_role: usersByRole,
    appointments_by_status: appointmentsByStatus,
    billing: {
      invoice_count: billing.invoice_count,
      total_billed: totalBilledCents / 100,
      total_collected: totalCollectedCents / 100,
      outstanding: (totalBilledCents - totalCollectedCents) / 100,
    },
    recent_audit_logs: recentAudits,
  });
});

app.use((_req, res) => {
  fail(res, "API endpoint not found.", 404);
});

app.use((_err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  fail(res, "Unexpected server error.", 500);
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`HMS server running on http://0.0.0.0:${PORT}`);
});
