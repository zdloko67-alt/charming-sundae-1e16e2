import {
  acceptInvite, getSettings, getUser, handleAuthCallback, login, logout,
  requestPasswordRecovery, signup, updateUser,
} from "@netlify/identity";
import "../static/style.css";
import "./vanialock.css";

const byId = (id) => document.getElementById(id);

class AdminApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

function notify(message, type = "") {
  const status = byId("status");
  status.textContent = message;
  status.className = `notice ${type}`;
  status.hidden = !message;
}

const errors = {
  admin_not_configured: "L’accès administrateur n’est pas encore configuré.",
  forbidden: "Cette adresse e-mail n’est pas autorisée à administrer VaniaLock.",
  unauthenticated: "Ta session a expiré. Reconnecte-toi pour continuer.",
  invalid_days: "Choisis une durée entre 1 et 3 650 jours.",
  license_not_found: "Clé de licence introuvable.",
  invalid_action: "Vérifie la clé et l’action choisie.",
};

async function adminApi(path, data) {
  const response = await fetch(`/api/admin/${path}`, data === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new AdminApiError(errors[result.code] ?? "Le service est indisponible. Réessaie dans un instant.", response.status);
  }
  return result;
}

function disableForm(form, disabled) {
  for (const button of form.querySelectorAll("button")) button.disabled = disabled;
}

async function loginPage() {
  const form = byId("auth-form");
  const email = form.elements.namedItem("email");
  const password = form.elements.namedItem("password");
  const settings = {
    login: ["Administration", "Connecte-toi avec ton adresse e-mail administrateur.", "Se connecter"],
    activate: ["Premier accès", "Utilise l’adresse autorisée et choisis un nouveau mot de passe.", "Créer mon accès"],
    recovery: ["Mot de passe oublié", "Indique ton adresse e-mail pour recevoir un lien de réinitialisation.", "Envoyer le lien"],
    reset: ["Nouveau mot de passe", "Choisis un mot de passe unique pour ton compte.", "Enregistrer"],
    invite: ["Accepter l’invitation", "Choisis un mot de passe unique pour ton compte.", "Activer mon compte"],
  };
  let mode = "login";
  let inviteToken;
  let busy = false;

  function changeMode(next) {
    mode = next;
    const [title, description, submit] = settings[mode];
    byId("auth-title").textContent = title;
    byId("auth-description").textContent = description;
    byId("auth-submit").textContent = submit;
    email.disabled = byId("auth-email-field").hidden = ["reset", "invite"].includes(mode);
    password.disabled = byId("auth-password-field").hidden = mode === "recovery";
    password.value = "";
    password.minLength = mode === "login" ? 0 : 12;
    password.autocomplete = mode === "login" ? "current-password" : "new-password";
    byId("auth-links").hidden = mode !== "login";
    byId("auth-back").hidden = mode === "login" || mode === "reset";
    notify("");
  }

  async function enterDashboard() {
    await adminApi("access");
    location.replace("/admin/");
  }

  for (const button of document.querySelectorAll("[data-mode]")) {
    button.addEventListener("click", () => {
      if (!busy) changeMode(button.dataset.mode);
    });
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    busy = true;
    disableForm(form, true);
    notify("");
    try {
      if (mode === "login") {
        await login(email.value.trim(), password.value);
        await enterDashboard();
      } else if (mode === "activate") {
        const identity = await getSettings();
        if (identity.disableSignup || identity.autoconfirm) {
          notify("Demande une invitation à la personne qui gère le site.", "error");
          return;
        }
        await signup(email.value.trim(), password.value);
        changeMode("login");
        notify("Ouvre le lien de confirmation envoyé à ton adresse e-mail.", "success");
      } else if (mode === "recovery") {
        try {
          await requestPasswordRecovery(email.value.trim());
        } catch (error) {
          if (error.status !== 404) throw error;
        }
        notify("Si le compte existe, un lien de réinitialisation a été envoyé.", "success");
      } else if (mode === "reset") {
        await updateUser({ password: password.value });
        await enterDashboard();
      } else if (inviteToken) {
        await acceptInvite(inviteToken, password.value);
        await enterDashboard();
      }
    } catch (error) {
      const message = mode === "login" ? "Vérifie ton adresse e-mail et ton mot de passe."
        : "Cette opération n’a pas abouti. Vérifie l’adresse ou demande un nouveau lien.";
      if (error instanceof AdminApiError && error.status === 403) await logout().catch(() => {});
      notify(error instanceof AdminApiError ? error.message : message, "error");
    } finally {
      busy = false;
      disableForm(form, false);
    }
  });

  try {
    const callback = location.hash ? await handleAuthCallback() : null;
    if (callback?.type === "recovery") changeMode("reset");
    else if (callback?.type === "invite") {
      inviteToken = callback.token;
      changeMode("invite");
    } else if (callback?.user || await getUser()) {
      try {
        await enterDashboard();
      } catch (error) {
        if (error.status === 403) await logout().catch(() => {});
        if (error.status !== 401) notify(error.message, "error");
      }
    }
  } catch {
    notify("Ce lien de connexion est invalide ou expiré. Demande un nouveau lien.", "error");
  } finally {
    form.querySelector("fieldset").disabled = false;
    byId("auth-links").hidden = mode !== "login";
  }
}

function renderLicenses(licenses) {
  const table = byId("licenses");
  table.replaceChildren();
  if (!licenses.length) {
    const cell = table.insertRow().insertCell();
    cell.colSpan = 5;
    cell.textContent = "Aucune licence pour le moment.";
    return;
  }
  for (const license of licenses) {
    const row = table.insertRow();
    const expired = license.expiresAt && Date.parse(license.expiresAt) <= Date.now();
    const state = license.revoked ? "Révoquée" : expired ? "Expirée" : "Active";
    for (const value of [license.keyHint, license.hwid || "Non activée", license.createdAt.slice(0, 10),
      license.expiresAt?.slice(0, 10) ?? "—", state]) {
      row.insertCell().textContent = value;
    }
  }
}

async function dashboardPage() {
  async function refresh() {
    const { licenses } = await adminApi("licenses");
    renderLicenses(licenses);
  }

  function showError(error) {
    if (error.status === 401 || error.status === 403) location.replace("/");
    else notify(error.message, "error");
  }

  function bindAction(id, action, done) {
    const form = byId(id);
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const data = new FormData(form, event.submitter);
      disableForm(form, true);
      try {
        const result = await action(data);
        notify(done(result), "success");
        await refresh();
      } catch (error) {
        showError(error);
      } finally {
        disableForm(form, false);
      }
    });
  }

  bindAction("create-license", (data) => adminApi("licenses", { days: Number(data.get("days")) }), ({ key }) => {
    byId("license-key").textContent = key;
    byId("new-license").hidden = false;
    return "Licence créée.";
  });
  bindAction("manage-license", (data) => adminApi("licenses/action", { key: data.get("key"), action: data.get("action") }), () => {
    byId("manage-license").reset();
    return "Licence mise à jour.";
  });
  byId("copy-key").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(byId("license-key").textContent);
      notify("Clé copiée.", "success");
    } catch {
      notify("La copie automatique a échoué. Sélectionne puis copie la clé manuellement.", "error");
    }
  });
  byId("logout").addEventListener("click", async () => {
    try {
      await logout();
      location.replace("/");
    } catch {
      notify("La déconnexion a échoué. Réessaie.", "error");
    }
  });
  try {
    await getUser();
    await refresh();
    byId("dashboard").hidden = byId("logout").hidden = false;
    notify("");
  } catch (error) {
    showError(error);
  }
}

if (document.body.dataset.page === "login") await loginPage();
else await dashboardPage();
