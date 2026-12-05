// app.js — AzadNet setup wizard and connect dashboard.
"use strict";

const $ = (id) => document.getElementById(id);
const state = {
  step: "welcome",
  configured: false,
  connected: false,
  workerURL: "",
  botUsername: "",
};

// ---------------------------------------------------------------- helpers

function show(panel) {
  document.querySelectorAll(".panel").forEach((p) => p.classList.add("hidden"));
  const el = $("panel-" + panel);
  if (el) el.classList.remove("hidden");
  state.step = panel;
  document.querySelectorAll(".step").forEach((s) => {
    const order = ["welcome", "cf", "bot", "deploy", "link", "connect"];
    const i = order.indexOf(s.dataset.step);
    const j = order.indexOf(panel);
    s.classList.toggle("active", i === j);
    s.classList.toggle("done", i < j || (state.configured && i < order.indexOf("connect")));
  });
  window.scrollTo({ top: 0, behavior: "smooth" });
}

let snackTimer = null;
function snack(msg, isError) {
  const bar = $("snackbar");
  bar.textContent = msg;
  bar.style.background = isError ? "var(--error)" : "var(--on-surface)";
  bar.classList.add("show");
  clearTimeout(snackTimer);
  snackTimer = setTimeout(() => bar.classList.remove("show"), 4200);
}

async function api(path, body) {
  const opts = body === undefined
    ? { method: "GET" }
    : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) };
  const resp = await fetch(path, opts);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.ok === false) {
    const err = new Error(data.error || ("HTTP " + resp.status));
    err.code = data.code;
    throw err;
  }
  return data;
}

function busy(btn, on) {
  btn.disabled = on;
  btn.style.opacity = on ? ".6" : "";
}

function confirmDialog(title, body) {
  return new Promise((resolve) => {
    const dlg = $("confirm-dialog");
    $("dialog-title").textContent = title;
    $("dialog-body").textContent = body;
    dlg.showModal();
    const done = (v) => {
      dlg.close();
      $("dialog-ok").removeEventListener("click", onOk);
      $("dialog-cancel").removeEventListener("click", onNo);
      resolve(v);
    };
    const onOk = () => done(true);
    const onNo = () => done(false);
    $("dialog-ok").addEventListener("click", onOk);
    $("dialog-cancel").addEventListener("click", onNo);
  });
}

// ---------------------------------------------------------------- steps

function goCF() { show("cf"); }
function goBot() {
  if (!state.hasCF) { snack(t("err_not_ready"), true); return; }
  show("bot");
}
function goDeploy() {
  if (!state.hasBot) { snack(t("err_not_ready"), true); return; }
  $("sum-account").textContent = state.accountName || "—";
  $("sum-bot").textContent = state.botUsername || "—";
  show("deploy");
}
function goLink() {
  if (!state.workerURL) { snack(t("err_not_ready"), true); return; }
  show("link");
}
function goConnect() { show("connect"); refreshState(); }

async function refreshState() {
  try {
    const s = await api("/api/state");
    state.configured = s.configured;
    state.connected = s.connected;
    state.workerURL = s.worker_url || "";
    state.botUsername = s.bot_username || "";
    state.accountName = s.account_name || "";
    if (s.worker_url) $("worker-url").textContent = s.worker_url;
    if (s.socks_addr) {
      $("socks-addr").textContent = s.socks_addr;
      $("socks-input").value = s.socks_addr;
    }
    $("stat-worker").textContent = s.worker_url || "—";
    $("stat-bot").textContent = s.bot_username ? "@" + s.bot_username : "—";
    $("stat-sessions").textContent = String(s.stats?.sessions ?? 0);
    $("stat-traffic").textContent = `${fmtBytes(s.stats?.up ?? 0)} ↑ / ${fmtBytes(s.stats?.down ?? 0)} ↓`;
    setConnUI(s.connected, false);
    if (s.lang && s.lang !== LANG) applyLang(s.lang);
    return s;
  } catch {
    return null;
  }
}

function fmtBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
}

function setConnUI(connected, connecting) {
  const chip = $("status-chip");
  const btn = $("connect-btn");
  if (connecting) {
    chip.dataset.state = "connecting";
    $("status-text").textContent = t("status_connecting");
    btn.disabled = true;
  } else if (connected) {
    chip.dataset.state = "on";
    $("status-text").textContent = t("status_on");
    btn.disabled = false;
    btn.textContent = t("disconnect");
    btn.classList.remove("filled");
    btn.classList.add("tonal");
    btn.dataset.i18n = "disconnect";
  } else {
    chip.dataset.state = "off";
    $("status-text").textContent = t("status_off");
    btn.disabled = false;
    btn.textContent = t("connect");
    btn.classList.add("filled");
    btn.classList.remove("tonal");
    btn.dataset.i18n = "connect";
  }
}

// ---------------------------------------------------------------- wire up

function init() {
  applyLang(LANG);

  // theme
  const savedTheme = localStorage.getItem("azadnet.theme") || "light";
  document.body.dataset.theme = savedTheme;
  $("theme-select").value = savedTheme;
  $("theme-btn").addEventListener("click", () => {
    const next = document.body.dataset.theme === "dark" ? "light" : "dark";
    document.body.dataset.theme = next;
    localStorage.setItem("azadnet.theme", next);
    $("theme-select").value = next;
  });

  $("lang-btn").addEventListener("click", () => {
    const next = LANG === "fa" ? "en" : "fa";
    applyLang(next);
    api("/api/lang", { lang: next }).catch(() => {});
    $("lang-select").value = next;
  });

  // reveal buttons for password fields
  document.querySelectorAll("[data-reveal]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const inp = $(btn.dataset.reveal);
      inp.type = inp.type === "password" ? "text" : "password";
    });
  });

  // navigation
  $("start-btn").addEventListener("click", goCF);
  $("skip-btn").addEventListener("click", goConnect);
  $("cf-back-btn").addEventListener("click", () => show("welcome"));
  $("bot-back-btn").addEventListener("click", goCF);
  $("deploy-back-btn").addEventListener("click", goBot);
  $("deploy-next-btn").addEventListener("click", goLink);
  $("settings-btn").addEventListener("click", () => show("settings"));
  $("settings-back-btn").addEventListener("click", goConnect);
  $("redo-btn").addEventListener("click", () => show("welcome"));
  $("link-skip-btn").addEventListener("click", goConnect);

  // stepper clicks (only to already-reached steps)
  document.querySelectorAll(".step").forEach((s) => {
    s.addEventListener("click", () => {
      if (s.classList.contains("done") || s.classList.contains("active")) {
        const name = s.dataset.step;
        if (name === "connect" || state.configured) goConnect();
        else show(name);
      }
    });
  });

  // ---- Cloudflare step
  api("/api/setup/cf/token-link").then((d) => {
    $("cf-token-link").href = d.url;
  }).catch(() => {});

  $("cf-validate-btn").addEventListener("click", async () => {
    const token = $("cf-token-input").value.trim();
    if (!token) return snack(t("err_fill_token"), true);
    const btn = $("cf-validate-btn");
    busy(btn, true);
    try {
      const d = await api("/api/setup/cf", { token });
      state.hasCF = true;
      state.accountName = d.account_name;
      snack(t("ok_cf"));
      goBot();
    } catch (e) {
      snack(e.code === "network" ? t("err_cf_network") : t("err_cf_invalid"), true);
    } finally {
      busy(btn, false);
    }
  });

  // ---- Bot step
  $("bot-validate-btn").addEventListener("click", async () => {
    const token = $("bot-token-input").value.trim();
    if (!token) return snack(t("err_fill_token"), true);
    const btn = $("bot-validate-btn");
    busy(btn, true);
    try {
      const d = await api("/api/setup/bot", { token });
      state.hasBot = true;
      state.botUsername = d.username || "";
      snack(d.validated ? t("ok_bot") : t("err_bot_pending"));
      goDeploy();
    } catch (e) {
      snack(t("err_bot_invalid"), true);
    } finally {
      busy(btn, false);
    }
  });

  // ---- Deploy step
  $("deploy-btn").addEventListener("click", async () => {
    const btn = $("deploy-btn");
    busy(btn, true);
    $("deploy-progress").classList.remove("hidden");
    $("deploy-success").classList.add("hidden");
    $("deploy-error").classList.add("hidden");
    try {
      const d = await api("/api/setup/deploy", {});
      state.workerURL = d.worker_url;
      $("worker-url").textContent = d.worker_url;
      $("deploy-success").classList.remove("hidden");
      $("deploy-next-btn").classList.remove("hidden");
      if (d.bot_validated === false) snack(t("err_bot_pending"), true);
      else snack(t("ok_deploy"));
    } catch (e) {
      $("deploy-error-msg").textContent = e.message;
      $("deploy-error").classList.remove("hidden");
    } finally {
      busy(btn, false);
      $("deploy-progress").classList.add("hidden");
    }
  });

  $("copy-worker-btn").addEventListener("click", () => copy($("worker-url").textContent));
  $("copy-socks-btn").addEventListener("click", () => copy($("socks-addr").textContent));

  // ---- Link step
  $("link-btn").addEventListener("click", async () => {
    const btn = $("link-btn");
    busy(btn, true);
    $("link-success").classList.add("hidden");
    $("link-error").classList.add("hidden");
    try {
      const d = await api("/api/bot/link", {});
      $("link-ok-msg").textContent = "@" + (d.username || "bot") + " · chat " + d.chat_id;
      $("link-success").classList.remove("hidden");
      snack(t("ok_link"));
      setTimeout(goConnect, 1200);
    } catch (e) {
      $("link-error-msg").textContent = e.message;
      $("link-error").classList.remove("hidden");
    } finally {
      busy(btn, false);
    }
  });

  // ---- Connect
  $("connect-btn").addEventListener("click", async () => {
    if (state.connected) {
      await api("/api/disconnect", {}).catch(() => {});
      state.connected = false;
      setConnUI(false, false);
      snack(t("ok_disconnected"));
      return;
    }
    setConnUI(false, true);
    try {
      const d = await api("/api/connect", {});
      state.connected = true;
      $("socks-addr").textContent = d.socks_addr;
      setConnUI(true, false);
      snack(t("ok_connected"));
    } catch (e) {
      setConnUI(false, false);
      snack(t("err_connect"), true);
    }
  });

  // ---- Settings
  $("settings-save-btn").addEventListener("click", async () => {
    const lang = $("lang-select").value;
    applyLang(lang);
    await api("/api/lang", { lang }).catch(() => {});
    await api("/api/settings", { socks_addr: $("socks-input").value.trim() }).catch(() => {});
    localStorage.setItem("azadnet.theme", $("theme-select").value);
    document.body.dataset.theme = $("theme-select").value;
    snack(t("copied"));
    goConnect();
  });

  $("reset-btn").addEventListener("click", async () => {
    if (!(await confirmDialog(t("reset_title"), t("reset_body")))) return;
    await api("/api/reset", {}).catch(() => {});
    location.reload();
  });

  // keep the dashboard fresh
  setInterval(() => {
    if (state.step === "connect") refreshState();
  }, 3000);

  // boot
  refreshState().then((s) => {
    if (s && s.configured) show("connect");
    else show("welcome");
  });
}

function copy(text) {
  navigator.clipboard?.writeText(text).then(
    () => snack(t("copied")),
    () => snack(text),
  );
}

document.addEventListener("DOMContentLoaded", init);
