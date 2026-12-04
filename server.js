const express = require("express");
const path = require("path");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
const port = Number(process.env.PORT || 3000);
const databaseUrl = process.env.DATABASE_URL;
const jwtSecret = process.env.JWT_SECRET;

if (!databaseUrl) throw new Error("DATABASE_URL environment variable is required");
if (!jwtSecret || jwtSecret.length < 32) throw new Error("Set JWT_SECRET to a random string of at least 32 characters");

const normalizedDatabaseUrl = new URL(databaseUrl);
normalizedDatabaseUrl.searchParams.delete("sslmode");

const pool = new Pool({
  connectionString: normalizedDatabaseUrl.toString(),
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));
app.use(require("cookie-parser")());
app.use("/assets", express.static(path.join(__dirname, "public-root")));
app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.get("/account.html", (_req, res) => res.sendFile(path.join(__dirname, "account.html")));
app.get("/account.js", (_req, res) => res.sendFile(path.join(__dirname, "account.js")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Слишком много попыток. Попробуйте позже." }
});

function publicUser(user) {
  return { id: user.id, name: user.name, email: user.email, role: user.role, createdAt: user.created_at };
}

function issueToken(user, res) {
  const token = jwt.sign({ sub: user.id, role: user.role }, jwtSecret, { expiresIn: "7d" });
  res.cookie("xboxgg_session", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

async function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.xboxgg_session;
    if (!token) return res.status(401).json({ error: "Требуется вход в аккаунт." });
    const payload = jwt.verify(token, jwtSecret);
    const result = await pool.query(
      "SELECT id, name, email, role, created_at FROM users WHERE id = $1",
      [payload.sub]
    );
    if (!result.rowCount) return res.status(401).json({ error: "Аккаунт не найден." });
    req.user = result.rows[0];
    next();
  } catch {
    return res.status(401).json({ error: "Сессия истекла. Войдите снова." });
  }
}

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (name.length < 2 || name.length > 40) return res.status(400).json({ error: "Имя должно содержать от 2 до 40 символов." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: "Введите корректный email." });
    if (password.length < 10 || password.length > 128) return res.status(400).json({ error: "Пароль должен содержать от 10 до 128 символов." });

    const passwordHash = await bcrypt.hash(password, 12);
    const adminEmail = String(process.env.ADMIN_EMAIL || "").trim().toLowerCase();
    const role = adminEmail && email === adminEmail ? "admin" : "user";
    const result = await pool.query(
      "INSERT INTO users (name, email, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING id, name, email, role, created_at",
      [name, email, passwordHash, role]
    );
    issueToken(result.rows[0], res);
    return res.status(201).json({ user: publicUser(result.rows[0]) });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "Аккаунт с таким email уже существует." });
    console.error("Registration error:", error);
    return res.status(500).json({ error: "Не удалось создать аккаунт. Попробуйте позже." });
  }
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const result = await pool.query(
      "SELECT id, name, email, password_hash, role, created_at FROM users WHERE email = $1",
      [email]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: "Неверный email или пароль." });
    }
    issueToken(user, res);
    return res.json({ user: publicUser(user) });
  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ error: "Не удалось выполнить вход. Попробуйте позже." });
  }
});

app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie("xboxgg_session", { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", path: "/" });
  res.json({ ok: true });
});

app.get("/api/me", requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));

app.patch("/api/me/profile", requireAuth, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    if (name.length < 2 || name.length > 40) {
      return res.status(400).json({ error: "Имя должно содержать от 2 до 40 символов." });
    }
    const result = await pool.query(
      "UPDATE users SET name = $1 WHERE id = $2 RETURNING id, name, email, role, created_at",
      [name, req.user.id]
    );
    req.user = result.rows[0];
    return res.json({ user: publicUser(req.user) });
  } catch (error) {
    console.error("Profile update error:", error);
    return res.status(500).json({ error: "Не удалось сохранить профиль." });
  }
});

app.patch("/api/me/password", requireAuth, async (req, res) => {
  try {
    const currentPassword = String(req.body.currentPassword || "");
    const newPassword = String(req.body.newPassword || "");
    const result = await pool.query("SELECT password_hash FROM users WHERE id = $1", [req.user.id]);
    if (!result.rowCount || !(await bcrypt.compare(currentPassword, result.rows[0].password_hash))) {
      return res.status(400).json({ error: "Текущий пароль указан неверно." });
    }
    if (newPassword.length < 10 || newPassword.length > 128) {
      return res.status(400).json({ error: "Новый пароль должен содержать от 10 до 128 символов." });
    }
    const passwordHash = await bcrypt.hash(newPassword, 12);
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, req.user.id]);
    return res.json({ ok: true, message: "Пароль успешно изменён." });
  } catch (error) {
    console.error("Password update error:", error);
    return res.status(500).json({ error: "Не удалось изменить пароль." });
  }
});

app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", service: "xbox-gg", database: "connected" });
  } catch {
    res.status(503).json({ status: "error", database: "disconnected" });
  }
});

async function start() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(40) NOT NULL,
      email VARCHAR(254) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role VARCHAR(16) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  app.listen(port, "0.0.0.0", () => console.log(`Xbox GG listening on port ${port}`));
}

start().catch((error) => {
  console.error("Startup failed:", error);
  process.exit(1);
});
