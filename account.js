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
  $("account").hidden = false;
  $("profileName").textContent = user.name;
  $("profileEmail").textContent = user.email;
  $("profileRole").textContent = user.role === "admin" ? "Администратор" : "Пользователь";
  $("profileDate").textContent = "С " + new Date(user.createdAt).toLocaleDateString("ru-RU");
  $("name").value = user.name;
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

request("/api/me")
  .then(({ user }) => showProfile(user))
  .catch(() => { location.href = "/account.html"; });
