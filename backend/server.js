import express from "express";
import helmet from "helmet";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import pg from "pg";
import rateLimit from "express-rate-limit";
import { randomBytes } from "node:crypto";
import { createWorker } from "tesseract.js";

const app = express();
app.set("trust proxy", 1);
const { Pool } = pg;
const PORT = process.env.PORT || 10000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET || randomBytes(48).toString("hex");
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const CARD_TEXT_CHECK_ORIGINS = new Set(["https://inscriptiongoogletv.onrender.com", "https://google-tv-2-yy00.onrender.com", "https://google-tv-3-26zw.onrender.com"]);
let cardOcrWorkerPromise;
function normalizeCardText(value) {
  return String(value || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim().replace(/\s+/g, " ");
}
async function readCardText(image) {
  if (!cardOcrWorkerPromise) cardOcrWorkerPromise = createWorker("fra+eng");
  const worker = await cardOcrWorkerPromise;
  const base64 = image.slice(image.indexOf(",") + 1);
  const result = await worker.recognize(Buffer.from(base64, "base64"));
  return result.data.text || "";
}
const SITE_ORIGIN = process.env.SITE_ORIGIN || "https://videolike.onrender.com";
const ALLOWED_SITE_ORIGINS = new Set([
  SITE_ORIGIN,
  "https://videolike.onrender.com",
  "https://inscriptiongoogletv.onrender.com",
  "https://google-tv-2-yy00.onrender.com",
  "https://google-tv-3-26zw.onrender.com"
]);



const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});

app.use(helmet());
app.use(express.json({ limit: "6mb" }));
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_SITE_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,OPTIONS");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: true, legacyHeaders: false });
app.use("/api", limiter);
app.use("/api", (req, res, next) => {
  if (!DATABASE_URL && !["/admin/login", "/logout"].includes(req.path)) return res.status(503).json({ error: "La base de données doit encore être reliée." });
  next();
});

if (DATABASE_URL) {
  await pool.query(`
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
  await pool.query(`
    CREATE TABLE IF NOT EXISTS reward_events (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      poster_id INTEGER NOT NULL CHECK (poster_id BETWEEN 1 AND 80),
      amount_fcfa INTEGER NOT NULL CHECK (amount_fcfa > 0),
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','funded')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(user_id, poster_id)
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS bonus_events (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      amount_fcfa INTEGER NOT NULL CHECK (amount_fcfa > 0),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("ALTER TABLE reward_events DROP CONSTRAINT IF EXISTS reward_events_poster_id_check");
  await pool.query("ALTER TABLE reward_events ADD CONSTRAINT reward_events_poster_id_check CHECK (poster_id BETWEEN 1 AND 80)");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS poster_reactions (
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      poster_id INTEGER NOT NULL CHECK (poster_id BETWEEN 1 AND 80),
      liked BOOLEAN NOT NULL DEFAULT FALSE,
      thumbed BOOLEAN NOT NULL DEFAULT FALSE,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, poster_id)
    )
  `);
  await pool.query("ALTER TABLE poster_reactions DROP CONSTRAINT IF EXISTS poster_reactions_poster_id_check");
  await pool.query("ALTER TABLE poster_reactions ADD CONSTRAINT poster_reactions_poster_id_check CHECK (poster_id BETWEEN 1 AND 80)");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS withdrawal_requests (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      network TEXT NOT NULL,
      phone TEXT NOT NULL,
      amount_fcfa INTEGER NOT NULL CHECK (amount_fcfa >= 0),
      status TEXT NOT NULL DEFAULT 'leader_review'
        CHECK (status IN ('leader_review','in_progress','admin_review','card_required','card_submitted','test_recharge_required','test_recharge_submitted','test_recharge_accepted','approved','rejected')),
      requires_card BOOLEAN NOT NULL DEFAULT FALSE,
      card_image TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("ALTER TABLE withdrawal_requests ADD COLUMN IF NOT EXISTS requires_card BOOLEAN NOT NULL DEFAULT FALSE");
  await pool.query("ALTER TABLE withdrawal_requests ADD COLUMN IF NOT EXISTS card_image TEXT");
  await pool.query("ALTER TABLE withdrawal_requests ADD COLUMN IF NOT EXISTS reactions_reset_at TIMESTAMPTZ");
  await pool.query("ALTER TABLE withdrawal_requests DROP CONSTRAINT IF EXISTS withdrawal_requests_status_check");
  await pool.query("ALTER TABLE withdrawal_requests ADD CONSTRAINT withdrawal_requests_status_check CHECK (status IN ('leader_review','in_progress','admin_review','card_required','card_submitted','test_recharge_required','test_recharge_submitted','test_recharge_accepted','approved','rejected'))");
}

function issueCookie(res, payload) {
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: "30d" });
  res.cookie("vl_session", token, {
    httpOnly: true, secure: true, sameSite: "lax", maxAge: 30 * 24 * 60 * 60 * 1000, path: "/"
  });
  return token;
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
    const token = issueCookie(res, { sub: String(result.rows[0].id), role: "member" });
    res.status(201).json({ user: result.rows[0], token });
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
    const token = issueCookie(res, { sub: String(result.rows[0].id), role: "member" });
    res.json({ ok: true, token });
  } catch (e) { console.error(e); res.status(500).json({ error: "Erreur du serveur." }); }
});
app.post("/api/admin/login", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (!ADMIN_PASSWORD || !ADMIN_EMAIL || email !== ADMIN_EMAIL || password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: "Identifiants administrateur incorrects." });
  }
  const token = issueCookie(res, { sub: "admin", role: "admin" });
  res.json({ ok: true, token });
});
app.get("/api/me", requireAuth, async (req, res) => {
  if (req.auth.role === "admin") return res.json({ role: "admin" });
  const result = await pool.query("SELECT id, nom, prenom, email, pays, formule, status FROM users WHERE id=$1", [req.auth.sub]);
  if (!result.rowCount) return res.status(404).json({ error: "Compte introuvable." });
  res.json({ role: "member", user: result.rows[0] });
});
app.get("/api/rewards/balance", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const user = await pool.query("SELECT status FROM users WHERE id=$1", [req.auth.sub]);
  if (!user.rowCount || user.rows[0].status !== "active") return res.status(403).json({ error: "Compte membre non activé." });
  const result = await pool.query(
    "SELECT COALESCE(SUM(amount_fcfa),0)::int AS total, COUNT(*)::int AS photos FROM reward_events WHERE user_id=$1 AND status='pending'",
    [req.auth.sub]
  );
  const bonus = await pool.query("SELECT COALESCE(amount_fcfa,0)::int AS amount FROM bonus_events WHERE user_id=$1", [req.auth.sub]);
  const bonusAmount = bonus.rows[0]?.amount || 0;
  res.json({ balance: result.rows[0].total + bonusAmount, photos: result.rows[0].photos, bonus: bonusAmount, status: "pending" });
});
app.post("/api/rewards/poster", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const posterId = Number(req.body?.posterId);
  if (!Number.isInteger(posterId) || posterId < 1 || posterId > 80) return res.status(400).json({ error: "Affiche invalide." });
  const user = await pool.query("SELECT formule, status FROM users WHERE id=$1", [req.auth.sub]);
  if (!user.rowCount || user.rows[0].status !== "active") return res.status(403).json({ error: "Compte membre non activé." });
  const reactions = await pool.query(
    "SELECT liked, thumbed FROM poster_reactions WHERE user_id=$1 AND poster_id=$2",
    [req.auth.sub, posterId]
  );
  if (!reactions.rowCount || !reactions.rows[0].liked || !reactions.rows[0].thumbed) {
    return res.status(409).json({ error: "Appuyez sur ♥️ et 👍 pour cette photo avant la récompense." });
  }
  const amounts = { STANDARD: 3750, PREMIUM: 8000, VIP: 19500 };
  const amount = amounts[user.rows[0].formule];
  await pool.query(
    "INSERT INTO reward_events (user_id, poster_id, amount_fcfa) VALUES ($1,$2,$3) ON CONFLICT (user_id, poster_id) DO NOTHING",
    [req.auth.sub, posterId, amount]
  );
  const result = await pool.query(
    "SELECT COALESCE(SUM(amount_fcfa),0)::int AS total, COUNT(*)::int AS photos FROM reward_events WHERE user_id=$1 AND status='pending'",
    [req.auth.sub]
  );
  const bonus = await pool.query("SELECT COALESCE(amount_fcfa,0)::int AS amount FROM bonus_events WHERE user_id=$1", [req.auth.sub]);
  const bonusAmount = bonus.rows[0]?.amount || 0;
  res.json({ balance: result.rows[0].total + bonusAmount, photos: result.rows[0].photos, bonus: bonusAmount, amount, status: "pending" });
});

app.get("/api/reactions", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const result = await pool.query("SELECT poster_id, liked, thumbed FROM poster_reactions WHERE user_id=$1", [req.auth.sub]);
  res.json({ reactions: result.rows });
});
app.put("/api/reactions/:posterId", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const posterId = Number(req.params.posterId);
  const liked = req.body?.liked === true;
  const thumbed = req.body?.thumbed === true;
  if (!Number.isInteger(posterId) || posterId < 1 || posterId > 80) return res.status(400).json({ error: "Affiche invalide." });
  await pool.query(`
    INSERT INTO poster_reactions (user_id, poster_id, liked, thumbed)
    VALUES ($1,$2,$3,$4)
    ON CONFLICT (user_id, poster_id) DO UPDATE
    SET liked=EXCLUDED.liked, thumbed=EXCLUDED.thumbed, updated_at=NOW()
  `, [req.auth.sub, posterId, liked, thumbed]);
  if (liked) {
    const completed = await pool.query("SELECT COUNT(*)::int AS total FROM poster_reactions WHERE user_id=$1 AND liked=TRUE AND thumbed=TRUE", [req.auth.sub]);
    if (completed.rows[0].total >= 80) {
      const member = await pool.query("SELECT formule FROM users WHERE id=$1", [req.auth.sub]);
      const bonuses = { PREMIUM: 52500, VIP: 150000 };
      const bonusAmount = bonuses[member.rows[0]?.formule] || 0;
      if (bonusAmount > 0) {
        await pool.query("INSERT INTO bonus_events (user_id, amount_fcfa) VALUES ($1,$2) ON CONFLICT (user_id) DO NOTHING", [req.auth.sub, bonusAmount]);
      }
    }
  }
  res.json({ ok: true, posterId, liked, thumbed });
});
app.post("/api/withdrawals", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const network = String(req.body?.network || "").trim();
  const phone = String(req.body?.phone || "").trim();
  if (!network || phone.length < 6 || phone.length > 30) return res.status(400).json({ error: "Choisissez un réseau et indiquez un numéro valide." });
  const user = await pool.query("SELECT status FROM users WHERE id=$1", [req.auth.sub]);
  if (!user.rowCount || user.rows[0].status !== "active") return res.status(403).json({ error: "Compte membre non activé." });
  const existing = await pool.query("SELECT id FROM withdrawal_requests WHERE user_id=$1 AND status IN ('leader_review','in_progress','admin_review','card_required','card_submitted','test_recharge_required','test_recharge_submitted') LIMIT 1", [req.auth.sub]);
  if (existing.rowCount) return res.status(409).json({ error: "Une demande de retrait est déjà en cours." });
  const cooldown = await pool.query("SELECT updated_at FROM withdrawal_requests WHERE user_id=$1 AND status='approved' ORDER BY updated_at DESC LIMIT 1", [req.auth.sub]);
  if (cooldown.rowCount) {
    const nextAllowedAt = new Date(cooldown.rows[0].updated_at).getTime() + 24 * 60 * 60 * 1000;
    if (Date.now() < nextAllowedAt) {
      const remainingHours = Math.ceil((nextAllowedAt - Date.now()) / 3600000);
      return res.status(429).json({ error: "Vous pourrez refaire un retrait 24 h après le dernier retrait accepté. Réessayez dans environ " + remainingHours + " h." });
    }
  }
  const total = await pool.query("SELECT COALESCE(SUM(amount_fcfa),0)::int AS total FROM reward_events WHERE user_id=$1 AND status='pending'", [req.auth.sub]);
  const bonus = await pool.query("SELECT COALESCE(amount_fcfa,0)::int AS amount FROM bonus_events WHERE user_id=$1", [req.auth.sub]);
  const withdrawalAmount = total.rows[0].total + (bonus.rows[0]?.amount || 0);
  if (withdrawalAmount <= 0) return res.status(400).json({ error: "Aucun solde disponible pour une demande de retrait." });
  const result = await pool.query(
    "INSERT INTO withdrawal_requests (user_id, network, phone, amount_fcfa, status, requires_card) VALUES ($1,$2,$3,$4,'in_progress', NOT EXISTS (SELECT 1 FROM withdrawal_requests WHERE user_id=$1)) RETURNING id, network, phone, amount_fcfa, status, requires_card, created_at",
    [req.auth.sub, network, phone, withdrawalAmount]
  );
  res.status(201).json({ request: result.rows[0] });
});
app.post("/api/withdrawals/:id/card", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const image = String(req.body?.image || "");
  if (!/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(image) || image.length > 5500000) {
    return res.status(400).json({ error: "Envoyez une image PNG, JPG ou WEBP de 4 Mo maximum." });
  }
  // Apply the member-name check to all three Google TV sites.
  if (CARD_TEXT_CHECK_ORIGINS.has(req.headers.origin)) {
    const member = await pool.query("SELECT nom, prenom FROM users WHERE id=$1", [req.auth.sub]);
    if (!member.rowCount) return res.status(404).json({ error: "Compte membre introuvable." });
    try {
      const recognizedText = normalizeCardText(await readCardText(image));
      const expectedNom = normalizeCardText(member.rows[0].nom);
      const expectedPrenom = normalizeCardText(member.rows[0].prenom);
      if (!expectedNom || !expectedPrenom || !recognizedText.includes(expectedNom) || !recognizedText.includes(expectedPrenom)) {
        return res.status(422).json({ error: "Carte refusée : le nom et le prénom doivent correspondre exactement à votre compte. Envoyez la carte qui vous a été personnalisée." });
      }
    } catch (error) {
      console.error("Card OCR verification failed:", error);
      return res.status(503).json({ error: "La vérification de la carte est momentanément indisponible. Réessayez dans quelques instants." });
    }
  }
  const result = await pool.query(
    "UPDATE withdrawal_requests SET card_image=$1, status='card_submitted', updated_at=NOW() WHERE id=$2 AND user_id=$3 AND requires_card=TRUE AND status='card_required' RETURNING id, status",
    [image, req.params.id, req.auth.sub]
  );
  if (!result.rowCount) return res.status(409).json({ error: "Cette demande n'attend pas de carte." });
  res.json({ request: result.rows[0] });
});
app.get("/api/withdrawals/history", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const result = await pool.query(
    "SELECT id, amount_fcfa, status, created_at, updated_at FROM withdrawal_requests WHERE user_id=$1 ORDER BY created_at DESC",
    [req.auth.sub]
  );
  res.json({ withdrawals: result.rows });
});
app.get("/api/withdrawals/me", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  // Compatibilité : si un retrait était déjà effectué avant l'ajout du reset,
  // effacer ses anciennes réactions une seule fois à la prochaine connexion.
  await pool.query(`
    WITH target AS (
      UPDATE withdrawal_requests
      SET reactions_reset_at=NOW()
      WHERE id=(
        SELECT id FROM withdrawal_requests
        WHERE user_id=$1 AND status='approved'
        ORDER BY created_at DESC LIMIT 1
      )
      AND reactions_reset_at IS NULL
      RETURNING user_id
    )
    DELETE FROM poster_reactions
    WHERE user_id IN (SELECT user_id FROM target)
  `, [req.auth.sub]);
  const result = await pool.query("SELECT id, network, phone, amount_fcfa, status, requires_card, created_at, updated_at FROM withdrawal_requests WHERE user_id=$1 ORDER BY created_at DESC LIMIT 1", [req.auth.sub]);
  const request = result.rows[0] || null;
  res.json({ request });
});
app.post("/api/withdrawals/:id/submit", requireAuth, async (req, res) => {
  if (req.auth.role !== "member") return res.status(403).json({ error: "Espace membre uniquement." });
  const result = await pool.query(
    "UPDATE withdrawal_requests SET status='admin_review', updated_at=NOW() WHERE id=$1 AND user_id=$2 AND status='in_progress' RETURNING id, status",
    [req.params.id, req.auth.sub]
  );
  if (!result.rowCount) return res.status(409).json({ error: "Le Leader doit d'abord lancer votre retrait." });
  res.json({ request: result.rows[0] });
});
app.post("/api/withdrawals/:id/test-recharge", requireAuth, async (req, res) => {
  const result = await pool.query(
    "UPDATE withdrawal_requests SET status='test_recharge_submitted', updated_at=NOW() WHERE id=$1 AND user_id=$2 AND status='test_recharge_required' RETURNING id, status",
    [req.params.id, req.auth.sub]
  );
  if (!result.rowCount) return res.status(409).json({ error: "Cette étape de test n'est plus disponible." });
  res.json({ request: result.rows[0] });
});
app.get("/api/admin/withdrawals", requireAuth, requireAdmin, async (_req, res) => {
  const result = await pool.query(`
    SELECT w.id, w.network, w.phone, w.amount_fcfa, w.status, w.created_at,
           w.requires_card, CASE WHEN w.status='card_submitted' THEN w.card_image ELSE NULL END AS card_image,
           u.nom, u.prenom, u.email, u.formule
    FROM withdrawal_requests w JOIN users u ON u.id=w.user_id
    ORDER BY w.created_at DESC
  `);
  res.json({ withdrawals: result.rows });
});
app.patch("/api/admin/withdrawals/:id/status", requireAuth, requireAdmin, async (req, res) => {
  const status = req.body?.status;
  if (!["card_required","test_recharge_required","test_recharge_accepted","approved","rejected"].includes(status)) return res.status(400).json({ error: "Statut invalide." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    let result;
    if (status === "card_required") {
      result = await client.query(
        "UPDATE withdrawal_requests SET status='card_required', updated_at=NOW() WHERE id=$1 AND status='in_progress' AND requires_card=TRUE RETURNING id, user_id, status",
        [req.params.id]
      );
    } else if (status === "test_recharge_required") {
      result = await client.query(
        "UPDATE withdrawal_requests SET status='test_recharge_required', updated_at=NOW() WHERE id=$1 AND status='card_submitted' RETURNING id, user_id, status",
        [req.params.id]
      );
    } else if (status === "test_recharge_accepted") {
      result = await client.query(
        "UPDATE withdrawal_requests SET status='test_recharge_accepted', updated_at=NOW() WHERE id=$1 AND status='test_recharge_submitted' RETURNING id, user_id, status",
        [req.params.id]
      );
    } else if (status === "approved") {
      // Card-first withdrawals can be completed only after the member has submitted
      // the final request and the admin confirms that the real payout was sent.
      result = await client.query(
        "UPDATE withdrawal_requests SET status='approved', reactions_reset_at=NOW(), updated_at=NOW() WHERE id=$1 AND ((status IN ('in_progress','admin_review') AND requires_card=FALSE) OR (status='test_recharge_submitted' AND requires_card=TRUE)) RETURNING id, user_id, status, created_at, requires_card"
        , [req.params.id]
      );
    } else {
      result = await client.query(
        "UPDATE withdrawal_requests SET status='rejected', updated_at=NOW() WHERE id=$1 AND status IN ('in_progress','admin_review','card_required','card_submitted') RETURNING id, user_id, status",
        [req.params.id]
      );
    }
    if (!result.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Demande introuvable ou étape de vérification non terminée." });
    }
    if (status === "approved") {
      // Debit only the rewards that existed when this withdrawal was requested.
      // Rewards earned while the request is being processed remain in the balance.
      await client.query(
        "DELETE FROM reward_events WHERE user_id=$1 AND status='pending' AND created_at <= $2",
        [result.rows[0].user_id, result.rows[0].created_at]
      );
      await client.query(
        "DELETE FROM bonus_events WHERE user_id=$1 AND created_at <= $2",
        [result.rows[0].user_id, result.rows[0].created_at]
      );
      // Reset photo reactions after every successfully completed withdrawal.
      await client.query("DELETE FROM poster_reactions WHERE user_id=$1", [result.rows[0].user_id]);
    }
    await client.query("COMMIT");
    res.json({ request: { id: result.rows[0].id, status: result.rows[0].status } });
  } catch (e) {
    await client.query("ROLLBACK");
    console.error(e);
    res.status(500).json({ error: "Impossible de traiter cette demande." });
  } finally {
    client.release();
  }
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
