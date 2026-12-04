const $ = (id) => document.getElementById(id);

async function request(url, options = {}) {
  const response = await fetch(url, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Что-то пошло не так.");
  return data;
}

function showMessage(id, message, ok = false) {
  const node = $(id);
  node.textContent = message;
  node.className = ok ? "message ok" : "message";
}

function showProfile(user) {
  $("loading").hidden = true;
  $("auth").hidden = true;
  $("account").hidden = false;
  $("profileName").textContent = user.name;
  $("profileEmail").textContent = user.email;
  $("profileRole").textContent = user.role === "admin" ? "Администратор" : "Пользователь";
  $("profileDate").textContent = "С " + new Date(user.createdAt).toLocaleDateString("ru-RU");
  $("name").value = user.name;
  $("adminLink").hidden = user.role !== "admin";
  loadBookings();
}

$("profileForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("saveProfile");
  button.disabled = true;
  showMessage("profileMessage", "");
  try {
    const { user } = await request("/api/me/profile", {
      method: "PATCH",
      body: JSON.stringify({ name: $("name").value.trim() })
    });
    showProfile(user);
    showMessage("profileMessage", "Имя успешно сохранено.", true);
  } catch (error) {
    showMessage("profileMessage", error.message);
  } finally {
    button.disabled = false;
  }
});

$("passwordForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("savePassword");
  const newPassword = $("newPassword").value;
  if (newPassword !== $("confirmPassword").value) {
    showMessage("passwordMessage", "Новые пароли не совпадают.");
    return;
  }
  button.disabled = true;
  showMessage("passwordMessage", "");
  try {
    const data = await request("/api/me/password", {
      method: "PATCH",
      body: JSON.stringify({
        currentPassword: $("currentPassword").value,
        newPassword
      })
    });
    $("passwordForm").reset();
    showMessage("passwordMessage", data.message || "Пароль изменён.", true);
  } catch (error) {
    showMessage("passwordMessage", error.message);
  } finally {
    button.disabled = false;
  }
});

$("logout").addEventListener("click", async () => {
  try {
    await request("/api/auth/logout", { method: "POST", body: "{}" });
    location.href = "/";
  } catch (error) {
    showMessage("profileMessage", error.message);
  }
});

async function loadBookings() {
  const root = $("bookingsList");
  try {
    const { bookings } = await request("/api/me/bookings");
    if (!bookings.length) {
      root.className = "empty";
      root.textContent = "Заявок пока нет. Перейди в каталог и выбери время аренды.";
      return;
    }
    root.className = "";
    const labels = { pending: "Ожидает подтверждения", confirmed: "Подтверждена", rejected: "Отклонена", cancelled: "Отменена", completed: "Завершена" };
    const payments = { unpaid: "Ожидает оплаты", paid: "Оплачено", refunded: "Возврат" };
    root.innerHTML = bookings.map((b) => {
      const date = new Date(b.starts_at).toLocaleString("ru-RU", { timeZone: b.timezone, dateStyle: "medium", timeStyle: "short" });
      return '<article class="booking"><h3>Заявка #' + b.id + ' · ' + date + '</h3>' +
        '<p>' + escapeHtml(b.console_name) + (b.game_title ? ' · ' + escapeHtml(b.game_title) : '') + '</p>' +
        '<p>' + (b.duration_minutes / 60) + ' ч · ' + Number(b.total_amount).toLocaleString("ru-RU") + ' ' + escapeHtml(b.currency) + '</p>' +
        '<p class="status">' + labels[b.status] + ' · ' + payments[b.payment_status] + '</p>' +
        (b.promo_code ? '<p>Промокод: ' + escapeHtml(b.promo_code) + '</p>' : '') +
        (b.telegram_contact ? '<p>Telegram: ' + escapeHtml(b.telegram_contact) + '</p>' : '') +
        (b.vk_contact ? '<p>VK: ' + escapeHtml(b.vk_contact) + '</p>' : '') +
        (b.status === "pending" ? '<button class="logout" type="button" data-cancel="' + b.id + '">Отменить заявку</button>' : '') +
        '</article>';
    }).join("");
    root.querySelectorAll("[data-cancel]").forEach((button) => button.addEventListener("click", async () => {
      if (!confirm("Отменить заявку #" + button.dataset.cancel + "?")) return;
      try { await request("/api/bookings/" + button.dataset.cancel + "/cancel", { method: "POST", body: "{}" }); loadBookings(); }
      catch (error) { showMessage("profileMessage", error.message); }
    }));
  } catch (error) {
    root.className = "empty";
    root.textContent = error.message;
  }
}
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[char]));
}

function showAuth(mode = "login") {
  $("loading").hidden = true;
  $("account").hidden = true;
  $("auth").hidden = false;
  const registering = mode === "register";
  $("loginForm").hidden = registering;
  $("registerForm").hidden = !registering;
  $("authTitle").textContent = registering ? "Создать аккаунт" : "Войти в Xbox GG";
  $("loginTab").style.borderColor = registering ? "var(--line)" : "var(--green)";
  $("registerTab").style.borderColor = registering ? "var(--green)" : "var(--line)";
  showMessage("authMessage", "");
}
$("loginTab").addEventListener("click", () => showAuth("login"));
$("registerTab").addEventListener("click", () => showAuth("register"));
$("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const { user } = await request("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email: $("loginEmail").value, password: $("loginPassword").value })
    });
    showProfile(user);
    const next = new URLSearchParams(location.search).get("next");
    if (next && next.startsWith("/") && !next.startsWith("//")) location.href = next;
  } catch (error) { showMessage("authMessage", error.message); }
});
$("registerForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const { user } = await request("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ name: $("registerName").value, email: $("registerEmail").value, password: $("registerPassword").value })
    });
    showProfile(user);
    const next = new URLSearchParams(location.search).get("next");
    if (next && next.startsWith("/") && !next.startsWith("//")) location.href = next;
  } catch (error) { showMessage("authMessage", error.message); }
});
request("/api/me")
  .then(({ user }) => showProfile(user))
  .catch(() => showAuth("login"));
