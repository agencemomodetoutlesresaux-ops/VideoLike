const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || "change-moi-123";
const DATA_FILE = path.join(__dirname, "users.json");

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

function loadUsers() {
  if (!fs.existsSync(DATA_FILE)) return [];
  try { return JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); } catch { return []; }
}
function saveUsers(users) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(users, null, 2));
}
function hashPass(pass) {
  return crypto.createHash("sha256").update(pass).digest("hex");
}
function requireAdmin(req, res, next) {
  if (req.headers["x-admin-key"] !== ADMIN_KEY) {
    return res.status(401).json({ error: "Accès admin refusé" });
  }
  next();
}

app.post("/api/register", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const pays = String(req.body.pays || "Bénin");
  const formule = String(req.body.formule || "STANDARD");
  if (!email || !password) return res.status(400).json({ error: "Email et mot de passe requis" });
  const users = loadUsers();
  if (users.find((u) => u.email === email)) return res.status(409).json({ error: "Compte déjà existant" });
  const user = { email, passwordHash: hashPass(password), pays, formule, active: false, solde: 0 };
  users.push(user);
  saveUsers(users);
  res.json({ user: { email, pays, formule, active: false, solde: 0 } });
});

app.post("/api/login", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const user = loadUsers().find((u) => u.email === email && u.passwordHash === hashPass(password));
  if (!user) return res.status(401).json({ error: "Identifiants invalides" });
  res.json({ user: { email: user.email, pays: user.pays, formule: user.formule, active: user.active, solde: user.solde } });
});

app.get("/api/status", (req, res) => {
  const email = String(req.query.email || "").trim().toLowerCase();
  const user = loadUsers().find((u) => u.email === email);
  if (!user) return res.status(404).json({ error: "Introuvable" });
  res.json({ user: { email: user.email, pays: user.pays, formule: user.formule, active: user.active, solde: user.solde } });
});

app.get("/api/admin/users", requireAdmin, (req, res) => {
  res.json({ users: loadUsers().map((u) => ({ email: u.email, pays: u.pays, formule: u.formule, active: u.active, solde: u.solde })) });
});

app.post("/api/admin/activate", requireAdmin, (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const users = loadUsers();
  const user = users.find((u) => u.email === email);
  if (!user) return res.status(404).json({ error: "Introuvable" });
  user.active = true;
  saveUsers(users);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log("Serveur sur port", PORT));
