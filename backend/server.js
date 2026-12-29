import express from "express";
import helmet from "helmet";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import rateLimit from "express-rate-limit";
import { randomBytes } from "node:crypto";

const app = express();
const { Pool } = pg;
const PORT = process.env.PORT || 10000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET || randomBytes(48).toString("hex");
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SITE_ORIGIN = process.env.SITE_ORIGIN || "https://videolike.onrender.com";

if (!JWT_SECRET || !ADMIN_EMAIL || !ADMIN_PASSWORD) {
  console.error("Missing required environment variables.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});

app.use(helmet());
app.use(express.json({ limit: "20kb" }));
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin === SITE_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PATCH,OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
app.use("/api", limiter);
app.use("/api", (req, res, next) => {
  if (!DATABASE_URL && !["/admin/login", "/logout"].includes(req.path)) return res.status(503).json({ error: "La base de données doit encore être reliée." });
  next();
});

if (DATABASE_URL) await pool.query(`
  CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    nom TEXT NOT NULL,
    prenom TEXT NOT NULL,
    dob DATE NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    pays TEXT NOT NULL,
    formule TEXT NOT NULL CHECK (formule IN ('STANDARD','PREMIUM','VIP')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','rejected')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  )
`);

function issueCookie(res, payload) {
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "7d" });
  res.cookie("vl_session", token, {
    httpOnly: true, secure: true, sameSite: "lax", maxAge: 7 * 24 * 60 * 60 * 1000, path: "/"
  });
}
function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.vl_session || req.headers.authorization?.replace(/^Bearer /, "");
    if (!token) return res.status(401).json({ error: "Connexion requise." });
    req.auth = jwt.verify(token, JWT_SECRET);
    next();
  } catch { return res.status(401).json({ error: "Session expirée." }); }
}
function requireAdmin(req, res, next) {
  if (req.auth?.role !== "admin") return res.status(403).json({ error: "Accès réservé à l'administrateur." });
  next();
}
app.use((req, res, next) => {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/(?:^|; )vl_session=([^;]+)/);
  req.cookies = req.cookies || {};
  if (match) req.cookies.vl_session = decodeURIComponent(match[1]);
  next();
});

app.get("/healthz", (_req, res) => res.json({ ok: true }));
app.post("/api/signup", async (req, res) => {
  try {
    const { nom, prenom, dob, email, password, pays, formule } = req.body || {};
    if (![nom, prenom, dob, email, password, pays, formule].every(v => typeof v === "string" && v.trim())) {
      return res.status(400).json({ error: "Veuillez remplir tous les champs." });
    }
    if (password.length < 8) return res.status(400).json({ error: "Le mot de passe doit contenir au moins 8 caractères." });
    const normalizedEmail = email.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) return res.status(400).json({ error: "Adresse e-mail invalide." });
    const allowedPlans = ["STANDARD", "PREMIUM", "VIP"];
    if (!allowedPlans.includes(formule)) return res.status(400).json({ error: "Formule invalide." });
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO users (nom, prenom, dob, email, password_hash, pays, formule) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, nom, prenom, email, pays, formule, status",
      [nom.trim(), prenom.trim(), dob, normalizedEmail, hash, pays.trim(), formule]
    );
    issueCookie(res, { sub: String(result.rows[0].id), role: "member" });
    res.status(201).json({ user: result.rows[0] });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "Un compte existe déjà avec cet e-mail." });
    console.error(e); res.status(500).json({ error: "Erreur du serveur." });
  }
});
app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");
    const result = await pool.query("SELECT id, password_hash FROM users WHERE email=$1", [email]);
    if (!result.rowCount || !(await bcrypt.compare(password, result.rows[0].password_hash))) {
      return res.status(401).json({ error: "E-mail ou mot de passe incorrect." });
    }
    issueCookie(res, { sub: String(result.rows[0].id), role: "member" });
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: "Erreur du serveur." }); }
});
app.post("/api/admin/login", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!ADMIN_PASSWORD || !ADMIN_EMAIL || email !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: "Identifiants administrateur incorrects." });
  }
  issueCookie(res, { sub: "admin", role: "admin" });
  res.json({ ok: true });
});
app.get("/api/me", requireAuth, async (req, res) => {
  if (req.auth.role === "admin") return res.json({ role: "admin" });
  const result = await pool.query("SELECT id, nom, prenom, email, pays, formule, status FROM users WHERE id=$1", [req.auth.sub]);
  if (!result.rowCount) return res.status(404).json({ error: "Compte introuvable." });
  res.json({ role: "member", user: result.rows[0] });
});
app.get("/api/admin/users", requireAuth, requireAdmin, async (_req, res) => {
  const result = await pool.query("SELECT id, nom, prenom, email, pays, formule, status, created_at FROM users ORDER BY created_at DESC");
  res.json({ users: result.rows });
});
app.patch("/api/admin/users/:id/status", requireAuth, requireAdmin, async (req, res) => {
  const status = req.body?.status;
  if (!["active", "rejected", "pending"].includes(status)) return res.status(400).json({ error: "Statut invalide." });
  const result = await pool.query("UPDATE users SET status=$1, updated_at=NOW() WHERE id=$2 RETURNING id, email, status", [status, req.params.id]);
  if (!result.rowCount) return res.status(404).json({ error: "Membre introuvable." });
  res.json({ user: result.rows[0] });
});
app.post("/api/logout", (_req, res) => { res.clearCookie("vl_session", { httpOnly: true, secure: true, sameSite: "lax", path: "/" }); res.json({ ok: true }); });

app.listen(PORT, "0.0.0.0", () => console.log(`VideoLike API listening on ${PORT}`));
