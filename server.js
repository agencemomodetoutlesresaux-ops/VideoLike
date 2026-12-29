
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
app.use(express.static(__dirname));

function loadUsers() {
  if (!fs.existsSync(DATA_FILE)) return [];
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
  } catch {
    return [];
  }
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

app.get("/", (req, res) => {
  const publicIndex = path.join(__dirname, "public", "index.html");
  if (fs.existsSync(publicIndex)) return res.sendFile(publicIndex);
  return res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/admin.html", (req, res) => {
  const publicAdmin = path.join(__dirname, "public", "admin.html");
  if (fs.existsSync(publicAdmin)) return res.sendFile(publicAdmin);
  return res.sendFile(path.join(__dirname, "admin.html"));
});

app.post("/api/login", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const users = loadUsers();
  const user = users.find((u) => u.email === email);
  if (!user) return res.status(401).json({ error: "Identifiants invalides" });
  if (user.passwordHash && user.passwordHash !== hashPass(password)) {
    return res.status(401).json({ error: "Identifiants invalides" });
  }
  res.json({ user: { email: user.email, active: Boolean(user.active) } });
});

app.get("/api/status", (req, res) => {
  const email = String(req.query.email || "").trim().toLowerCase();
  const user = loadUsers().find((u) => u.email === email);
  if (!user) return res.status(404).json({ error: "Compte introuvable" });
  res.json({ user: { email: user.email, active: Boolean(user.active) } });
});

app.get("/api/admin/users", requireAdmin, (req, res) => {
  res.json({
    users: loadUsers().map((u) => ({
      email: u.email,
      active: Boolean(u.active),
    })),
  });
});

app.post("/api/admin/activate", requireAdmin, (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const users = loadUsers();
  const user = users.find((u) => u.email === email);
  if (!user) return res.status(404).json({ error: "Compte introuvable" });
  user.active = true;
  saveUsers(users);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log("Server listening on " + PORT));
