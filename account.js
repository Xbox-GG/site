const $ = (id) => document.getElementById(id);
let mode = "login";
function setMode(next) {
  mode = next;
  $("loginTab").classList.toggle("active", mode === "login");
  $("registerTab").classList.toggle("active", mode === "register");
  $("nameField").hidden = mode !== "register";
  $("name").required = mode === "register";
  $("heading").textContent = mode === "login" ? "Твой аккаунт" : "Создать аккаунт";
  $("subtitle").textContent = mode === "login" ? "Войди в свой аккаунт Xbox GG." : "Зарегистрируйся, чтобы пользоваться Xbox GG.";
  $("submit").textContent = mode === "login" ? "Войти" : "Создать аккаунт";
  $("password").autocomplete = mode === "login" ? "current-password" : "new-password";
  $("message").textContent = "";
  $("message").className = "message";
}
$("loginTab").addEventListener("click", () => setMode("login"));
$("registerTab").addEventListener("click", () => setMode("register"));

async function request(url, options = {}) {
  const response = await fetch(url, { credentials: "same-origin", headers: { "Content-Type": "application/json", ...(options.headers || {}) }, ...options });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Что-то пошло не так.");
  return data;
}
function showProfile(user) {
  $("authPanel").style.display = "none";
  $("profilePanel").style.display = "block";
  $("profileName").textContent = user.name;
  $("profileEmail").textContent = user.email;
  $("profileRole").textContent = user.role === "admin" ? "Администратор" : "Пользователь";
  $("profileDate").textContent = "Аккаунт создан: " + new Date(user.createdAt).toLocaleDateString("ru-RU");
}
$("authForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("submit");
  const message = $("message");
  button.disabled = true;
  message.textContent = "";
  try {
    const payload = { email: $("email").value.trim(), password: $("password").value };
    if (mode === "register") payload.name = $("name").value.trim();
    const data = await request("/api/auth/" + mode, { method: "POST", body: JSON.stringify(payload) });
    showProfile(data.user);
  } catch (error) {
    message.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
$("logout").addEventListener("click", async () => {
  try { await request("/api/auth/logout", { method: "POST", body: "{}" }); location.reload(); }
  catch (error) { $("profileMessage").textContent = error.message; }
});
request("/api/me").then(({ user }) => showProfile(user)).catch(() => {});
