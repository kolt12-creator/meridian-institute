import express from "express";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createClient } from "@libsql/client";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === "production";

const ADMIN_USER = process.env.ADMIN_USER || "registrar";
const ADMIN_PASS = process.env.ADMIN_PASS || "ChangeMeBeforeProduction!2026";
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");

const TURSO_DATABASE_URL = process.env.TURSO_DATABASE_URL;
const TURSO_AUTH_TOKEN = process.env.TURSO_AUTH_TOKEN;

if (IS_PROD) {
  if (!process.env.ADMIN_PASS || ADMIN_PASS === "ChangeMeBeforeProduction!2026") {
    console.error("FATAL: Set a strong ADMIN_PASS environment variable in production.");
    process.exit(1);
  }
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    console.error("FATAL: Set a 32+ character SESSION_SECRET in production.");
    process.exit(1);
  }
  if (!TURSO_DATABASE_URL) {
    console.error("FATAL: Set TURSO_DATABASE_URL in production.");
    process.exit(1);
  }
}

app.set("trust proxy", 1);
app.disable("x-powered-by");

// --- Security Headers ---
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'"
    ].join("; ")
  );
  if (IS_PROD) {
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains"
    );
  }
  next();
});

app.use(express.json({ limit: "16kb" }));

// Serve only files inside public/
app.use(
  express.static(path.join(__dirname, "public"), {
    dotfiles: "deny",
    index: ["index.html", "portfolio.html"]
  })
);

// --- Turso (libSQL) Cloud SQLite Database ---
const db = createClient({
  url: TURSO_DATABASE_URL || "file:./mihs.db",
  authToken: TURSO_AUTH_TOKEN
});

async function initDb() {
  await db.execute(`
    CREATE TABLE IF NOT EXISTS inquiries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      program TEXT NOT NULL,
      study_mode TEXT NOT NULL,
      notes TEXT DEFAULT '',
      status TEXT DEFAULT 'New',
      created_at TEXT DEFAULT (datetime('now'))
    );
  `);
}

// --- Exact 11 Programs & Study Mode Rules ---
const HEALTH_SCIENCE_PROGRAMS = new Set([
  "Diploma in Clinical Medicine and Public Health",
  "Diploma in Nursing",
  "Diploma in Pharmacy",
  "Diploma in Medical Laboratory Sciences",
  "Diploma in Nutrition and Dietetics (DL)",
  "Diploma in Public Health (DL)"
]);

const SOCIAL_SCIENCE_PROGRAMS = new Set([
  "Diploma in Project Planning and Management",
  "Diploma in Social Work and Development",
  "Diploma in Climate Change and Disaster Risk Management",
  "Diploma in Procurement and Logistics Management",
  "Diploma in Monitoring & Evaluation"
]);

const ALLOWED_PROGRAMS = new Set([
  ...HEALTH_SCIENCE_PROGRAMS,
  ...SOCIAL_SCIENCE_PROGRAMS
]);

const ALLOWED_MODES = new Set(["Face-to-face", "Virtual"]);

// --- Rate Limiter ---
const rateBuckets = new Map();
function rateLimit({ windowMs, max, keyPrefix }) {
  return (req, res, next) => {
    const ip = req.ip || "unknown";
    const key = `${keyPrefix}:${ip}`;
    const now = Date.now();
    let entry = rateBuckets.get(key);

    if (!entry || now > entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      rateBuckets.set(key, entry);
    }

    entry.count += 1;
    if (entry.count > max) {
      return res
        .status(429)
        .json({ error: "Too many requests. Please try again later." });
    }
    next();
  };
}

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateBuckets.entries()) {
    if (now > v.resetAt) rateBuckets.delete(k);
  }
}, 60_000).unref();

// --- Signed HttpOnly Session Helpers ---
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

function signToken(payloadObj) {
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payloadB64)
    .digest("base64url");
  return `${payloadB64}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sig] = parts;

  const expectedSig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payloadB64)
    .digest("base64url");

  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const payload = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString("utf8")
    );
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const out = {};
  for (const pair of header.split(";")) {
    const idx = pair.indexOf("=");
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function safeEqualText(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireAuth(req, res, next) {
  const cookies = parseCookies(req);
  const session = verifyToken(cookies.mihs_session);
  if (!session || session.role !== "registrar") {
    return res.status(401).json({ error: "Unauthorized. Please sign in." });
  }
  req.user = session;
  next();
}

function verifySameOrigin(req, res, next) {
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (origin) {
    try {
      const parsed = new URL(origin);
      if (parsed.host !== host) {
        return res.status(403).json({ error: "Invalid request origin." });
      }
    } catch {
      return res.status(403).json({ error: "Malformed Origin header." });
    }
  }
  next();
}

// --- Auth Routes ---
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 8,
  keyPrefix: "login"
});

app.post("/api/auth/login", verifySameOrigin, loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== "string" || typeof password !== "string") {
    return res.status(400).json({ error: "Username and password required." });
  }

  const userOk = safeEqualText(username.trim(), ADMIN_USER);
  const passOk = safeEqualText(password, ADMIN_PASS);

  if (!userOk || !passOk) {
    return res.status(401).json({ error: "Invalid credentials." });
  }

  const token = signToken({
    sub: ADMIN_USER,
    role: "registrar",
    exp: Date.now() + SESSION_TTL_MS
  });

  const cookieParts = [
    `mihs_session=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
  ];
  if (IS_PROD) cookieParts.push("Secure");

  res.setHeader("Set-Cookie", cookieParts.join("; "));
  res.json({ ok: true });
});

app.post("/api/auth/logout", verifySameOrigin, (req, res) => {
  const cookieParts = [
    "mihs_session=",
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    "Max-Age=0"
  ];
  if (IS_PROD) cookieParts.push("Secure");
  res.setHeader("Set-Cookie", cookieParts.join("; "));
  res.json({ ok: true });
});

// --- Public Admission Inquiry Submission ---
const inquiryLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  keyPrefix: "inquiry"
});

app.post("/api/inquiries", verifySameOrigin, inquiryLimiter, async (req, res) => {
  const body = req.body || {};
  const rawName = body.full_name ?? body.fullName;
  const rawMode = body.study_mode ?? body.studyMode;

  const fullName = typeof rawName === "string" ? rawName.trim() : "";
  const phone = typeof body.phone === "string" ? body.phone.trim() : "";
  const program = typeof body.program === "string" ? body.program.trim() : "";
  const studyMode = typeof rawMode === "string" ? rawMode.trim() : "";
  const notes = typeof body.notes === "string" ? body.notes.trim() : "";

  if (fullName.length < 2 || fullName.length > 100) {
    return res
      .status(400)
      .json({ error: "Please enter a valid full name (2–100 characters)." });
  }
  if (!/^\+?[0-9\s\-()]{7,20}$/.test(phone)) {
    return res
      .status(400)
      .json({ error: "Please enter a valid phone or WhatsApp number." });
  }
  if (!ALLOWED_PROGRAMS.has(program)) {
    return res
      .status(400)
      .json({ error: "Please select a valid diploma program." });
  }
  if (!ALLOWED_MODES.has(studyMode)) {
    return res
      .status(400)
      .json({ error: "Please select Face-to-face or Virtual study mode." });
  }
  if (HEALTH_SCIENCE_PROGRAMS.has(program) && studyMode !== "Face-to-face") {
    return res.status(400).json({
      error: `${program} is offered strictly Face-to-face. Please select Face-to-face as your study mode.`
    });
  }
  if (notes.length > 500) {
    return res
      .status(400)
      .json({ error: "Notes must be 500 characters or fewer." });
  }

  try {
    const result = await db.execute({
      sql: `
        INSERT INTO inquiries (full_name, phone, program, study_mode, notes)
        VALUES (?, ?, ?, ?, ?)
      `,
      args: [fullName, phone, program, studyMode, notes]
    });

    const rowId = result.lastInsertRowid ? String(result.lastInsertRowid) : "new";
    console.log(
      `[NEW INQUIRY #${rowId}] ${fullName} | ${phone} | ${program} (${studyMode})`
    );

    res.status(201).json({
      ok: true,
      message: "Admission inquiry submitted."
    });
  } catch (err) {
    console.error("Database insert error:", err);
    res.status(500).json({ error: "Could not save inquiry right now." });
  }
});

// --- Protected Registrar Endpoints ---
app.get("/api/inquiries", requireAuth, async (req, res) => {
  try {
    const result = await db.execute(`
      SELECT id, full_name, phone, program, study_mode, notes, status, created_at
      FROM inquiries
      ORDER BY id DESC
      LIMIT 200
    `);
    res.json({ inquiries: result.rows });
  } catch (err) {
    console.error("Database read error:", err);
    res.status(500).json({ error: "Could not load inquiries." });
  }
});

app.get("/api/health", (req, res) => {
  res.json({ ok: true });
});

async function startServer() {
  await initDb();
  app.listen(PORT, () => {
    console.log(`Secure Meridian server running at http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});