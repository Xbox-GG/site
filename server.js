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
if (!jwtSecret || jwtSecret.length < 32) throw new Error("JWT_SECRET must be at least 32 characters");

const normalizedDatabaseUrl = new URL(databaseUrl);
normalizedDatabaseUrl.searchParams.delete("sslmode");
const pool = new Pool({
  connectionString: normalizedDatabaseUrl.toString(),
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false,
  max: 8,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(require("cookie-parser")());
app.use((req, res, next) => {
  if (req.path.startsWith("/api/") && ["POST", "PATCH", "PUT", "DELETE"].includes(req.method)) {
    const origin = req.get("origin");
    const fetchSite = req.get("sec-fetch-site");
    if ((origin && new URL(origin).host !== req.get("host")) || fetchSite === "cross-site") {
      return res.status(403).json({ error: "Недопустимый источник запроса." });
    }
  }
  next();
});
app.use("/assets", express.static(path.join(__dirname, "public-root")));
for (const page of ["index.html", "account.html", "catalog.html", "booking.html", "admin.html"]) {
  app.get(page === "index.html" ? "/" : "/" + page, (_req, res) => res.sendFile(path.join(__dirname, page)));
}
for (const script of ["account.js", "catalog.js", "booking.js", "admin.js"]) {
  app.get("/" + script, (_req, res) => res.sendFile(path.join(__dirname, script)));
}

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
  const token = jwt.sign({ sub: user.id }, jwtSecret, { expiresIn: "7d" });
  res.cookie("xboxgg_session", token, {
    httpOnly: true, secure: process.env.NODE_ENV === "production",
    sameSite: "lax", path: "/", maxAge: 7 * 24 * 60 * 60 * 1000
  });
}
async function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.xboxgg_session;
    if (!token) return res.status(401).json({ error: "Войдите в аккаунт." });
    const payload = jwt.verify(token, jwtSecret);
    const result = await pool.query(
      "SELECT id, name, email, role, is_active, created_at FROM public.users WHERE id = $1",
      [payload.sub]
    );
    if (!result.rowCount || !result.rows[0].is_active) return res.status(401).json({ error: "Аккаунт заблокирован или не найден." });
    req.user = result.rows[0];
    return next();
  } catch {
    return res.status(401).json({ error: "Сессия истекла. Войдите снова." });
  }
}
function requireAdmin(req, res, next) {
  if (req.user?.role !== "admin") return res.status(403).json({ error: "Доступ только для администратора." });
  return next();
}
const adminOnly = [requireAuth, requireAdmin];
const validId = (value) => Number.isSafeInteger(Number(value)) && Number(value) > 0;
const cleanText = (value, max = 500) => String(value ?? "").trim().slice(0, max);
const timeRegex = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/;
const money = (value) => Math.round(Number(value) * 100) / 100;

app.post("/api/auth/register", authLimiter, async (req, res) => {
  try {
    const name = cleanText(req.body.name, 40);
    const email = cleanText(req.body.email, 254).toLowerCase();
    const password = String(req.body.password || "");
    if (name.length < 2) return res.status(400).json({ error: "Имя должно содержать от 2 до 40 символов." });
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Введите корректный email." });
    if (password.length < 10 || password.length > 128) return res.status(400).json({ error: "Пароль должен содержать от 10 до 128 символов." });
    const passwordHash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "INSERT INTO public.users (name,email,password_hash,role) VALUES ($1,$2,$3,'user') RETURNING id,name,email,role,created_at",
      [name, email, passwordHash]
    );
    issueToken(result.rows[0], res);
    return res.status(201).json({ user: publicUser(result.rows[0]) });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "Аккаунт с таким email уже существует." });
    console.error("Registration error:", error);
    return res.status(500).json({ error: "Не удалось создать аккаунт." });
  }
});
app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = cleanText(req.body.email, 254).toLowerCase();
    const password = String(req.body.password || "");
    const result = await pool.query(
      "SELECT id,name,email,password_hash,role,is_active,created_at FROM public.users WHERE email=$1",
      [email]
    );
    const user = result.rows[0];
    if (!user || !user.is_active || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: "Неверный email или пароль." });
    }
    issueToken(user, res);
    return res.json({ user: publicUser(user) });
  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ error: "Не удалось выполнить вход." });
  }
});
app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie("xboxgg_session", {
    httpOnly: true, secure: process.env.NODE_ENV === "production",
    sameSite: "lax", path: "/"
  });
  res.json({ ok: true });
});
app.get("/api/me", requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));
app.patch("/api/me/profile", requireAuth, async (req, res) => {
  try {
    const name = cleanText(req.body.name, 40);
    if (name.length < 2) return res.status(400).json({ error: "Имя должно содержать от 2 до 40 символов." });
    const result = await pool.query(
      "UPDATE public.users SET name=$1 WHERE id=$2 RETURNING id,name,email,role,created_at",
      [name, req.user.id]
    );
    res.json({ user: publicUser(result.rows[0]) });
  } catch (error) {
    console.error("Profile update error:", error);
    res.status(500).json({ error: "Не удалось сохранить профиль." });
  }
});
app.patch("/api/me/password", requireAuth, async (req, res) => {
  try {
    const currentPassword = String(req.body.currentPassword || "");
    const newPassword = String(req.body.newPassword || "");
    const result = await pool.query("SELECT password_hash FROM public.users WHERE id=$1", [req.user.id]);
    if (!result.rowCount || !(await bcrypt.compare(currentPassword, result.rows[0].password_hash))) {
      return res.status(400).json({ error: "Текущий пароль указан неверно." });
    }
    if (newPassword.length < 10 || newPassword.length > 128) return res.status(400).json({ error: "Новый пароль должен содержать от 10 до 128 символов." });
    await pool.query("UPDATE public.users SET password_hash=$1 WHERE id=$2", [await bcrypt.hash(newPassword, 12), req.user.id]);
    res.json({ ok: true, message: "Пароль успешно изменён." });
  } catch (error) {
    console.error("Password update error:", error);
    res.status(500).json({ error: "Не удалось изменить пароль." });
  }
});

app.get("/api/public/catalog", async (_req, res) => {
  try {
    const [consoles, games, settings, hours] = await Promise.all([
      pool.query("SELECT id,name,description,status,hourly_price,min_duration_minutes,max_duration_minutes FROM public.consoles ORDER BY id"),
      pool.query("SELECT id,title,description,genre,cover_url FROM public.games WHERE is_active=true ORDER BY title"),
      pool.query("SELECT timezone,currency,booking_step_minutes FROM public.site_settings WHERE id=1"),
      pool.query("SELECT weekday,open_time,close_time,is_closed FROM public.opening_hours ORDER BY weekday")
    ]);
    res.json({ consoles: consoles.rows, games: games.rows, settings: settings.rows[0] || { timezone: "Europe/Moscow", currency: "₽", booking_step_minutes: 30 }, hours: hours.rows });
  } catch (error) {
    console.error("Catalog error:", error);
    res.status(500).json({ error: "Не удалось загрузить каталог." });
  }
});

app.get("/api/public/availability", async (req, res) => {
  try {
    const date = String(req.query.date || "");
    const consoleId = Number(req.query.consoleId);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !validId(consoleId)) return res.status(400).json({ error: "Укажите дату и консоль." });
    const settings = (await pool.query("SELECT timezone FROM public.site_settings WHERE id=1")).rows[0] || { timezone: "Europe/Moscow" };
    const [hours, bookings, consoleResult] = await Promise.all([
      pool.query("SELECT weekday,open_time,close_time,is_closed FROM public.opening_hours WHERE weekday=EXTRACT(DOW FROM $1::date)", [date]),
      pool.query(
        "SELECT to_char(starts_at AT TIME ZONE $3,'HH24:MI') AS start_time,to_char(ends_at AT TIME ZONE $3,'HH24:MI') AS end_time FROM public.bookings WHERE console_id=$1 AND status IN ('pending','confirmed') AND starts_at < (($2::date + INTERVAL '1 day') AT TIME ZONE $3) AND ends_at > ($2::date::timestamp AT TIME ZONE $3)",
        [consoleId, date, settings.timezone]
      ),
      pool.query("SELECT status,min_duration_minutes,max_duration_minutes FROM public.consoles WHERE id=$1", [consoleId])
    ]);
    if (!consoleResult.rowCount) return res.status(404).json({ error: "Консоль не найдена." });
    res.json({ hours: hours.rows[0] || null, bookings: bookings.rows, console: consoleResult.rows[0], timezone: settings.timezone });
  } catch (error) {
    console.error("Availability error:", error);
    res.status(500).json({ error: "Не удалось проверить расписание." });
  }
});

app.post("/api/bookings", requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    const consoleId = Number(req.body.consoleId);
    const gameId = req.body.gameId ? Number(req.body.gameId) : null;
    const startLocal = String(req.body.startLocal || "");
    const durationMinutes = Number(req.body.durationMinutes);
    const promoText = cleanText(req.body.promoCode, 32).toUpperCase();
    const comment = cleanText(req.body.comment, 500);
    const telegramContact = cleanText(req.body.telegramContact, 100);
    const vkContact = cleanText(req.body.vkContact, 100);
    if ((req.body.telegramContact && !telegramContact) || (req.body.vkContact && !vkContact)) return res.status(400).json({ error: "Проверьте контактную информацию." });
    if (!validId(consoleId) || !timeRegex.test(startLocal) || !Number.isInteger(durationMinutes)) {
      return res.status(400).json({ error: "Проверьте выбранную консоль, дату и продолжительность." });
    }
    await client.query("BEGIN");
    const consoleResult = await client.query("SELECT * FROM public.consoles WHERE id=$1 FOR UPDATE", [consoleId]);
    if (!consoleResult.rowCount) throw Object.assign(new Error("Консоль не найдена."), { status: 404 });
    const consoleData = consoleResult.rows[0];
    if (consoleData.status !== "available") throw Object.assign(new Error("Эта консоль сейчас недоступна для бронирования."), { status: 409 });
    if (durationMinutes < consoleData.min_duration_minutes || durationMinutes > consoleData.max_duration_minutes) {
      throw Object.assign(new Error("Выбранная продолжительность недоступна."), { status: 400 });
    }
    const settingsResult = await client.query("SELECT timezone,booking_step_minutes FROM public.site_settings WHERE id=1");
    const settings = settingsResult.rows[0] || { timezone: "Europe/Moscow", booking_step_minutes: 30 };
    if (durationMinutes % settings.booking_step_minutes !== 0) throw Object.assign(new Error("Продолжительность должна соответствовать шагу бронирования."), { status: 400 });
    const startResult = await client.query(
      "SELECT ($1::timestamp AT TIME ZONE $2) AS starts_at, EXTRACT(DOW FROM $1::timestamp)::int AS weekday, to_char($1::timestamp,'HH24:MI:SS') AS local_time, to_char($1::timestamp + ($3::int * INTERVAL '1 minute'),'HH24:MI:SS') AS local_end_time, to_char(($1::timestamp + ($3::int * INTERVAL '1 minute'))::date,'YYYY-MM-DD') AS local_end_date, to_char($1::timestamp::date,'YYYY-MM-DD') AS local_date",
      [startLocal, settings.timezone, durationMinutes]
    );
    const startInfo = startResult.rows[0];
    const startAt = startInfo.starts_at;
    const endAt = new Date(new Date(startAt).getTime() + durationMinutes * 60000);
    if (new Date(startAt).getTime() <= Date.now()) throw Object.assign(new Error("Нельзя оформить бронь на прошедшее время."), { status: 400 });
    const hoursResult = await client.query("SELECT * FROM public.opening_hours WHERE weekday=$1", [startInfo.weekday]);
    const hours = hoursResult.rows[0];
    const withinHours = hours && !hours.is_closed &&
      String(startInfo.local_time) >= String(hours.open_time) &&
      String(startInfo.local_end_time) <= String(hours.close_time) &&
      startInfo.local_date === startInfo.local_end_date;
    if (!withinHours) throw Object.assign(new Error("Выбранное время выходит за рамки рабочего расписания."), { status: 400 });
    let game = null;
    if (gameId) {
      const gameResult = await client.query("SELECT id,title FROM public.games WHERE id=$1 AND is_active=true", [gameId]);
      if (!gameResult.rowCount) throw Object.assign(new Error("Выбранная игра недоступна."), { status: 400 });
      game = gameResult.rows[0];
    }
    const overlap = await client.query(
      "SELECT id FROM public.bookings WHERE console_id=$1 AND status IN ('pending','confirmed') AND starts_at < $3 AND ends_at > $2 LIMIT 1",
      [consoleId, startAt, endAt]
    );
    if (overlap.rowCount) throw Object.assign(new Error("Это время уже занято. Выберите другой интервал."), { status: 409 });
    const subtotal = money(Number(consoleData.hourly_price) * durationMinutes / 60);
    let discount = 0;
    let promo = null;
    if (promoText) {
      const promoResult = await client.query("SELECT * FROM public.promo_codes WHERE code=$1 FOR UPDATE", [promoText]);
      promo = promoResult.rows[0];
      if (!promo || !promo.is_active || (promo.starts_at && new Date(promo.starts_at) > new Date()) || (promo.ends_at && new Date(promo.ends_at) < new Date())) {
        throw Object.assign(new Error("Промокод недействителен или срок его действия истёк."), { status: 400 });
      }
      const usage = await client.query(
        "SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE user_id=$2)::int AS user_total FROM public.bookings WHERE promo_code_id=$1 AND status NOT IN ('cancelled','rejected')",
        [promo.id, req.user.id]
      );
      if (promo.max_uses && usage.rows[0].total >= promo.max_uses) throw Object.assign(new Error("Лимит использований промокода исчерпан."), { status: 400 });
      if (usage.rows[0].user_total >= promo.max_uses_per_user) throw Object.assign(new Error("Вы уже использовали этот промокод максимально допустимое число раз."), { status: 400 });
      discount = promo.discount_type === "percent" ? money(subtotal * Number(promo.discount_value) / 100) : money(Math.min(subtotal, Number(promo.discount_value)));
    }
    const total = Math.max(0, money(subtotal - discount));
    const inserted = await client.query(
      "INSERT INTO public.bookings (user_id,console_id,game_id,starts_at,ends_at,duration_minutes,hourly_price,subtotal,discount_amount,total_amount,promo_code_id,promo_code,comment,telegram_contact,vk_contact) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id,status,payment_status,starts_at,ends_at,duration_minutes,total_amount",
      [req.user.id, consoleId, gameId, startAt, endAt, durationMinutes, consoleData.hourly_price, subtotal, discount, total, promo?.id || null, promo?.code || null, comment, telegramContact || null, vkContact || null]
    );
    await client.query("COMMIT");
    res.status(201).json({ booking: inserted.rows[0], paymentInstructions: (await pool.query("SELECT payment_instructions FROM public.site_settings WHERE id=1")).rows[0]?.payment_instructions || "" });
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    res.status(error.status || 500).json({ error: error.status ? error.message : "Не удалось оформить заявку. Попробуйте позже." });
    if (!error.status) console.error("Booking creation error:", error);
  } finally {
    client.release();
  }
});

app.get("/api/me/bookings", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT b.id,b.starts_at,b.ends_at,b.duration_minutes,b.total_amount,b.discount_amount,b.promo_code,b.status,b.payment_status,b.comment,b.telegram_contact,b.vk_contact,b.created_at,c.name AS console_name,g.title AS game_title,s.currency,s.timezone FROM public.bookings b JOIN public.consoles c ON c.id=b.console_id LEFT JOIN public.games g ON g.id=b.game_id CROSS JOIN public.site_settings s WHERE b.user_id=$1 ORDER BY b.starts_at DESC LIMIT 100",
      [req.user.id]
    );
    res.json({ bookings: result.rows });
  } catch (error) {
    console.error("My bookings error:", error);
    res.status(500).json({ error: "Не удалось загрузить аренды." });
  }
});
app.post("/api/bookings/:id/cancel", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      "UPDATE public.bookings SET status='cancelled',updated_at=NOW() WHERE id=$1 AND user_id=$2 AND status='pending' RETURNING id",
      [req.params.id, req.user.id]
    );
    if (!result.rowCount) return res.status(409).json({ error: "Отменить можно только заявку, ожидающую подтверждения." });
    res.json({ ok: true });
  } catch (error) {
    console.error("Cancel booking error:", error);
    res.status(500).json({ error: "Не удалось отменить заявку." });
  }
});

app.get("/api/admin/overview", ...adminOnly, async (_req, res) => {
  try {
    const [bookings, consoles, games, promos, hours, settings, stats] = await Promise.all([
      pool.query("SELECT b.*,u.name AS user_name,u.email AS user_email,c.name AS console_name,g.title AS game_title FROM public.bookings b JOIN public.users u ON u.id=b.user_id JOIN public.consoles c ON c.id=b.console_id LEFT JOIN public.games g ON g.id=b.game_id ORDER BY b.created_at DESC LIMIT 200"),
      pool.query("SELECT * FROM public.consoles ORDER BY id"),
      pool.query("SELECT * FROM public.games ORDER BY created_at DESC"),
      pool.query("SELECT * FROM public.promo_codes ORDER BY created_at DESC"),
      pool.query("SELECT * FROM public.opening_hours ORDER BY weekday"),
      pool.query("SELECT * FROM public.site_settings WHERE id=1"),
      pool.query("SELECT COUNT(*)::int AS users,(SELECT COUNT(*)::int FROM public.bookings) AS bookings,(SELECT COUNT(*)::int FROM public.bookings WHERE status='pending') AS pending,(SELECT COALESCE(SUM(total_amount),0)::numeric(12,2) FROM public.bookings WHERE payment_status='paid') AS revenue FROM public.users")
    ]);
    res.json({ bookings: bookings.rows, consoles: consoles.rows, games: games.rows, promos: promos.rows, hours: hours.rows, settings: settings.rows[0], stats: stats.rows[0] });
  } catch (error) {
    console.error("Admin overview error:", error);
    res.status(500).json({ error: "Не удалось загрузить панель администратора." });
  }
});
app.get("/api/admin/users", ...adminOnly, async (req, res) => {
  try {
    const q = cleanText(req.query.q, 100);
    const result = await pool.query(
      "SELECT u.id,u.name,u.email,u.role,u.is_active,u.created_at,COUNT(b.id)::int AS bookings_count FROM public.users u LEFT JOIN public.bookings b ON b.user_id=u.id WHERE ($1='' OR u.name ILIKE '%'||$1||'%' OR u.email ILIKE '%'||$1||'%') GROUP BY u.id ORDER BY u.created_at DESC LIMIT 500",
      [q]
    );
    res.json({ users: result.rows });
  } catch (error) {
    console.error("Admin users error:", error);
    res.status(500).json({ error: "Не удалось загрузить пользователей." });
  }
});
app.get("/api/admin/users/:id/bookings", ...adminOnly, async (req, res) => {
  try {
    if (!validId(req.params.id)) return res.status(400).json({ error: "Некорректный ID пользователя." });
    const result = await pool.query(
      "SELECT b.id,b.starts_at,b.duration_minutes,b.total_amount,b.status,b.payment_status,c.name AS console_name,g.title AS game_title FROM public.bookings b JOIN public.consoles c ON c.id=b.console_id LEFT JOIN public.games g ON g.id=b.game_id WHERE b.user_id=$1 ORDER BY b.created_at DESC LIMIT 100",
      [req.params.id]
    );
    res.json({ bookings: result.rows });
  } catch (error) {
    console.error("Admin user bookings error:", error);
    res.status(500).json({ error: "Не удалось загрузить историю бронирований." });
  }
});
app.patch("/api/admin/users/:id", ...adminOnly, async (req, res) => {
  const id = Number(req.params.id);
  if (!validId(id)) return res.status(400).json({ error: "Некорректный ID пользователя." });
  if (id === Number(req.user.id)) return res.status(400).json({ error: "Нельзя изменить собственную роль или заблокировать свой аккаунт." });
  const role = req.body.role;
  const isActive = req.body.isActive;
  if (role !== undefined && !["user","admin"].includes(role)) return res.status(400).json({ error: "Некорректная роль." });
  if (isActive !== undefined && typeof isActive !== "boolean") return res.status(400).json({ error: "Некорректный статус аккаунта." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const target = await client.query("SELECT id,role,is_active FROM public.users WHERE id=$1 FOR UPDATE", [id]);
    if (!target.rowCount) { await client.query("ROLLBACK"); return res.status(404).json({ error: "Пользователь не найден." }); }
    const current = target.rows[0];
    const nextRole = role === undefined ? current.role : role;
    const nextActive = isActive === undefined ? current.is_active : isActive;
    if (current.role === "admin" && (nextRole !== "admin" || !nextActive)) {
      const admins = await client.query("SELECT COUNT(*)::int AS count FROM public.users WHERE role='admin' AND is_active=true");
      if (admins.rows[0].count <= 1) { await client.query("ROLLBACK"); return res.status(409).json({ error: "Нельзя отключить последнего активного администратора." }); }
    }
    const updated = await client.query(
      "UPDATE public.users SET role=$1,is_active=$2 WHERE id=$3 RETURNING id,name,email,role,is_active,created_at",
      [nextRole,nextActive,id]
    );
    await client.query("COMMIT");
    res.json({ user: updated.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK").catch(()=>{});
    console.error("Admin user update error:", error);
    res.status(500).json({ error: "Не удалось обновить аккаунт." });
  } finally { client.release(); }
});
app.post("/api/admin/games", ...adminOnly, async (req, res) => {
  try {
    const title = cleanText(req.body.title, 120);
    if (title.length < 2) return res.status(400).json({ error: "Укажите название игры." });
    const result = await pool.query(
      "INSERT INTO public.games (title,description,genre,cover_url,is_active) VALUES ($1,$2,$3,$4,$5) RETURNING *",
      [title, cleanText(req.body.description, 2000), cleanText(req.body.genre, 60), cleanText(req.body.coverUrl, 1000), req.body.isActive !== false]
    );
    res.status(201).json({ game: result.rows[0] });
  } catch (error) {
    res.status(error.code === "23505" ? 409 : 500).json({ error: error.code === "23505" ? "Такая игра уже есть." : "Не удалось добавить игру." });
  }
});
app.patch("/api/admin/games/:id", ...adminOnly, async (req, res) => {
  try {
    const title = cleanText(req.body.title, 120);
    if (title.length < 2) return res.status(400).json({ error: "Укажите название игры." });
    const result = await pool.query(
      "UPDATE public.games SET title=$1,description=$2,genre=$3,cover_url=$4,is_active=$5,updated_at=NOW() WHERE id=$6 RETURNING *",
      [title, cleanText(req.body.description, 2000), cleanText(req.body.genre, 60), cleanText(req.body.coverUrl, 1000), req.body.isActive !== false, req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Игра не найдена." });
    res.json({ game: result.rows[0] });
  } catch (error) {
    res.status(error.code === "23505" ? 409 : 500).json({ error: error.code === "23505" ? "Такая игра уже есть." : "Не удалось сохранить игру." });
  }
});
app.delete("/api/admin/games/:id", ...adminOnly, async (req, res) => {
  await pool.query("UPDATE public.games SET is_active=false,updated_at=NOW() WHERE id=$1", [req.params.id]);
  res.json({ ok: true });
});
app.post("/api/admin/consoles", ...adminOnly, async (req, res) => {
  try {
    const name = cleanText(req.body.name, 80);
    const price = Number(req.body.hourlyPrice);
    const min = Number(req.body.minDurationMinutes || 60);
    const max = Number(req.body.maxDurationMinutes || 480);
    if (name.length < 2 || !Number.isFinite(price) || price < 0 || !Number.isInteger(min) || !Number.isInteger(max) || min < 30 || max < min) return res.status(400).json({ error: "Проверьте параметры консоли." });
    const result = await pool.query("INSERT INTO public.consoles (name,description,hourly_price,min_duration_minutes,max_duration_minutes) VALUES ($1,$2,$3,$4,$5) RETURNING *", [name, cleanText(req.body.description, 1000), price, min, max]);
    res.status(201).json({ console: result.rows[0] });
  } catch (error) { console.error(error); res.status(500).json({ error: "Не удалось добавить консоль." }); }
});
app.patch("/api/admin/consoles/:id", ...adminOnly, async (req, res) => {
  try {
    const name = cleanText(req.body.name, 80);
    const price = Number(req.body.hourlyPrice);
    const min = Number(req.body.minDurationMinutes);
    const max = Number(req.body.maxDurationMinutes);
    const status = ["available","busy","offline"].includes(req.body.status) ? req.body.status : "available";
    if (name.length < 2 || !Number.isFinite(price) || price < 0 || !Number.isInteger(min) || !Number.isInteger(max) || min < 30 || max < min) return res.status(400).json({ error: "Проверьте параметры консоли." });
    const result = await pool.query("UPDATE public.consoles SET name=$1,description=$2,hourly_price=$3,min_duration_minutes=$4,max_duration_minutes=$5,status=$6 WHERE id=$7 RETURNING *", [name, cleanText(req.body.description,1000), price,min,max,status,req.params.id]);
    if (!result.rowCount) return res.status(404).json({ error: "Консоль не найдена." });
    res.json({ console: result.rows[0] });
  } catch (error) { console.error(error); res.status(500).json({ error: "Не удалось сохранить консоль." }); }
});
app.put("/api/admin/hours", ...adminOnly, async (req, res) => {
  const hours = Array.isArray(req.body.hours) ? req.body.hours : [];
  if (hours.length !== 7) return res.status(400).json({ error: "Нужно передать расписание на все 7 дней." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const item of hours) {
      const weekday = Number(item.weekday);
      if (!Number.isInteger(weekday) || weekday < 0 || weekday > 6 || !/^\d{2}:\d{2}$/.test(item.openTime) || !/^\d{2}:\d{2}$/.test(item.closeTime) || (!item.isClosed && item.closeTime <= item.openTime)) throw new Error("Некорректное расписание.");
      await client.query("INSERT INTO public.opening_hours (weekday,open_time,close_time,is_closed) VALUES ($1,$2,$3,$4) ON CONFLICT (weekday) DO UPDATE SET open_time=EXCLUDED.open_time,close_time=EXCLUDED.close_time,is_closed=EXCLUDED.is_closed", [weekday,item.openTime,item.closeTime,!!item.isClosed]);
    }
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (error) { await client.query("ROLLBACK"); res.status(400).json({ error: error.message || "Не удалось сохранить расписание." }); }
  finally { client.release(); }
});
app.patch("/api/admin/settings", ...adminOnly, async (req, res) => {
  try {
    const timezone = cleanText(req.body.timezone, 64);
    const currency = cleanText(req.body.currency, 8);
    const paymentInstructions = cleanText(req.body.paymentInstructions, 2000);
    const step = Number(req.body.bookingStepMinutes);
    if (!timezone || !currency || ![15,30,60].includes(step)) return res.status(400).json({ error: "Проверьте настройки сайта." });
    try { await pool.query("SELECT NOW() AT TIME ZONE $1", [timezone]); }
    catch { return res.status(400).json({ error: "Укажите корректный часовой пояс IANA, например Europe/Moscow." }); }
    await pool.query("UPDATE public.site_settings SET timezone=$1,currency=$2,payment_instructions=$3,booking_step_minutes=$4,updated_at=NOW() WHERE id=1", [timezone,currency,paymentInstructions,step]);
    res.json({ ok: true });
  } catch (error) { console.error(error); res.status(500).json({ error: "Не удалось сохранить настройки." }); }
});
app.post("/api/admin/promos", ...adminOnly, async (req, res) => {
  try {
    const code = cleanText(req.body.code, 32).toUpperCase().replace(/\s/g, "");
    const type = req.body.discountType;
    const value = Number(req.body.discountValue);
    const maxUses = req.body.maxUses ? Number(req.body.maxUses) : null;
    const perUser = Number(req.body.maxUsesPerUser || 1);
    const startsAt = req.body.startsAt ? new Date(req.body.startsAt) : null;
    const endsAt = req.body.endsAt ? new Date(req.body.endsAt) : null;
    if (code.length < 3 || !["percent","fixed"].includes(type) || !Number.isFinite(value) || value <= 0 || (type === "percent" && value > 100) || (maxUses !== null && (!Number.isInteger(maxUses) || maxUses < 1)) || !Number.isInteger(perUser) || perUser < 1 || (startsAt && Number.isNaN(startsAt.getTime())) || (endsAt && Number.isNaN(endsAt.getTime())) || (startsAt && endsAt && endsAt <= startsAt)) return res.status(400).json({ error: "Проверьте параметры промокода и срок его действия." });
    const result = await pool.query("INSERT INTO public.promo_codes (code,discount_type,discount_value,starts_at,ends_at,max_uses,max_uses_per_user,is_active) VALUES ($1,$2,$3,$4,$5,$6,$7,true) RETURNING *", [code,type,value,startsAt,endsAt,maxUses,perUser]);
    res.status(201).json({ promo: result.rows[0] });
  } catch (error) { res.status(error.code === "23505" ? 409 : 500).json({ error: error.code === "23505" ? "Такой промокод уже существует." : "Не удалось создать промокод." }); }
});
app.patch("/api/admin/promos/:id", ...adminOnly, async (req, res) => {
  try {
    const active = !!req.body.isActive;
    const result = await pool.query("UPDATE public.promo_codes SET is_active=$1 WHERE id=$2 RETURNING *", [active,req.params.id]);
    if (!result.rowCount) return res.status(404).json({ error: "Промокод не найден." });
    res.json({ promo: result.rows[0] });
  } catch (error) { res.status(500).json({ error: "Не удалось обновить промокод." }); }
});
app.patch("/api/admin/bookings/:id", ...adminOnly, async (req, res) => {
  try {
    const allowedStatuses = ["pending","confirmed","rejected","cancelled","completed"];
    const allowedPayments = ["unpaid","paid","refunded"];
    const status = req.body.status;
    const paymentStatus = req.body.paymentStatus;
    if (status && !allowedStatuses.includes(status)) return res.status(400).json({ error: "Некорректный статус заявки." });
    if (paymentStatus && !allowedPayments.includes(paymentStatus)) return res.status(400).json({ error: "Некорректный статус оплаты." });
    const result = await pool.query(
      "UPDATE public.bookings SET status=COALESCE($1,status),payment_status=COALESCE($2,payment_status),admin_note=COALESCE($3,admin_note),updated_at=NOW() WHERE id=$4 RETURNING *",
      [status || null,paymentStatus || null,req.body.adminNote === undefined ? null : cleanText(req.body.adminNote,1000),req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: "Заявка не найдена." });
    res.json({ booking: result.rows[0] });
  } catch (error) { console.error(error); res.status(500).json({ error: "Не удалось обновить заявку." }); }
});

app.get("/health", async (_req, res) => {
  try { await pool.query("SELECT 1"); res.json({ status: "ok", service: "xbox-gg", database: "connected" }); }
  catch { res.status(503).json({ status: "error", database: "disconnected" }); }
});
async function start() {
  await pool.query("SELECT 1 FROM public.users LIMIT 1");
  await pool.query("SELECT 1 FROM public.site_settings WHERE id=1");
  app.listen(port, "0.0.0.0", () => console.log("Xbox GG listening on port " + port));
}
start().catch((error) => { console.error("Startup failed:", error); process.exit(1); });
