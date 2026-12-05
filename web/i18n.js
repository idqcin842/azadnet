// i18n.js — AzadNet UI strings. English is the source language; Persian is the
// second language. Add a language by adding a block here and an <option> in the
// settings select.
"use strict";

const I18N = {
  en: {
    theme: "Theme", theme_light: "Light", theme_dark: "Dark",
    step_welcome: "Welcome", step_cf: "Cloudflare", step_bot: "Telegram bot",
    step_deploy: "Deploy", step_link: "Link bot", step_connect: "Connect",

    welcome_title: "A free internet, through Telegram + Cloudflare",
    welcome_body: "AzadNet turns a Cloudflare Worker you deploy yourself into an encrypted relay, and uses your Telegram bot as the secure key to it. No account, no server to rent — just your own two tokens.",
    welcome_f1_t: "End-to-end encrypted",
    welcome_f1_d: "Every byte between you and the Worker is sealed with AES-256-GCM. Even Cloudflare's edge only moves ciphertext.",
    welcome_f2_t: "Two-minute setup",
    welcome_f2_d: "Paste your Cloudflare token — the app creates and deploys the Worker for you, automatically.",
    welcome_f3_t: "Your bot, your key",
    welcome_f3_d: "A Telegram bot you own gates access and sends you connection alerts.",
    get_started: "Get started", already_setup: "Already set up? Connect",

    cf_title: "Connect your Cloudflare account",
    cf_body: "AzadNet deploys its relay Worker into your own Cloudflare account. For that it needs an API token with a single permission: Workers Scripts (Edit).",
    cf_how_title: "How to create the token",
    cf_how_1: "Click “Create Cloudflare token” below — the form opens with all permissions pre-filled.",
    cf_how_2: "Review the summary (it must show: Account · Workers Scripts · Edit) and click Continue to summary → Create Token.",
    cf_how_3: "Copy the token (it is shown only once) and paste it here.",
    cf_create_token: "Create Cloudflare token",
    cf_warn_title: "Keep the token safe",
    cf_warn_body: "This token can only manage Workers scripts — nothing else. Still, treat it like a password: never share it, and revoke it after setup if you like (the Worker keeps working without it).",
    cf_token_label: "Cloudflare API token", cf_token_ph: "Paste your Cloudflare API token",
    validate_continue: "Validate & continue", back: "Back", continue: "Continue",

    bot_title: "Create your Telegram bot",
    bot_body: "The bot is your identity inside AzadNet: it unlocks the relay and notifies you when a device connects. You create it once, in Telegram, with BotFather.",
    bot_how_title: "Step by step",
    bot_how_1: "Open Telegram and start a chat with @BotFather.",
    bot_how_2: "Send the command /newbot and choose a name and username for your bot.",
    bot_how_3: "BotFather replies with the bot token — copy it and paste it below.",
    bot_open_botfather: "Open @BotFather",
    bot_warn_title: "Important warnings",
    bot_warn_1: "Never share your bot token — anyone with it controls your bot. AzadNet stores it encrypted on this device only.",
    bot_warn_2: "Use a dedicated bot for AzadNet, not a bot that runs other services.",
    bot_warn_3: "Automated traffic can trigger Telegram rate limits (FLOOD_WAIT). The app paces itself, but heavy use may slow down.",
    bot_warn_4: "Circumvention tools may be restricted in your country. Understand your local laws before use.",
    bot_token_label: "Telegram bot token", bot_token_ph: "123456789:AA...",

    deploy_title: "Deploy your relay",
    deploy_body: "One click: AzadNet generates your personal encryption key, builds the Worker and deploys it to Cloudflare. The key never leaves this device in readable form.",
    summary_account: "Cloudflare account", summary_bot: "Telegram bot", summary_worker: "Worker name",
    deploy_now: "Deploy now",
    deploy_ok_title: "Worker deployed", deploy_ok_body: "Your private relay is live:",
    deploy_fail_title: "Deployment failed", copy: "Copy", copied: "Copied!",

    link_title: "Link your bot",
    link_body: "Finally, prove the bot is yours: open your bot in Telegram, press Start (/start), then come back here and press the button below.",
    link_how_title: "What happens next",
    link_how_1: "AzadNet finds your chat with the bot and links it to this installation.",
    link_how_2: "Your bot will send connection alerts to that chat.",
    link_how_3: "No phone number or account ever leaves your device.",
    link_check: "Check for /start", skip_later: "Skip for now",
    link_ok_title: "Bot linked", link_fail_title: "Not linked yet",

    connect_title: "You are ready",
    status_off: "Not connected", status_on: "Connected", status_connecting: "Connecting…",
    connect: "Connect", disconnect: "Disconnect",
    connect_socks_title: "Local SOCKS5 proxy",
    connect_socks_body: "Point your browser or apps at this proxy. For quick browsing, set your system proxy to it or use a proxy-switching extension.",
    connect_stats_title: "Session",
    stat_worker: "Relay", stat_bot: "Bot", stat_sessions: "Active connections", stat_traffic: "Traffic",
    settings: "Settings", run_setup_again: "Run setup again",

    settings_title: "Settings", settings_lang: "Language", settings_socks: "SOCKS5 listen address",
    settings_theme: "Theme", save: "Save", reset_everything: "Reset everything",
    cancel: "Cancel", confirm: "Confirm",
    reset_title: "Reset everything?",
    reset_body: "This deletes your tokens, key and settings on this device. Your Cloudflare Worker is not deleted — you can remove it from the Cloudflare dashboard.",

    err_cf_invalid: "Cloudflare rejected the token. Check it and try again.",
    err_cf_network: "Could not reach Cloudflare. Check your internet connection.",
    err_bot_invalid: "Telegram rejected the bot token. Check it and try again.",
    err_bot_pending: "The bot token is saved. It will be verified through your Worker after deployment.",
    err_fill_token: "Please paste the token first.",
    err_not_ready: "Finish setup first.",
    err_connect: "Could not connect. Check the relay and try again.",
    ok_cf: "Cloudflare token accepted.", ok_bot: "Bot token accepted.",
    ok_deploy: "Worker deployed successfully.", ok_link: "Bot linked successfully.",
    ok_connected: "Connected. Point your apps at the local SOCKS5 proxy.",
    ok_disconnected: "Disconnected.",
  },

  fa: {
    theme: "پوسته", theme_light: "روشن", theme_dark: "تیره",
    step_welcome: "خوش‌آمدید", step_cf: "کلودفلر", step_bot: "ربات تلگرام",
    step_deploy: "استقرار", step_link: "اتصال ربات", step_connect: "اتصال",

    welcome_title: "اینترنت آزاد، از مسیر تلگرام و کلودفلر",
    welcome_body: "آزادنت یک Worker کلودفلر که خودتان مستقر می‌کنید را به یک رله رمزنگاری‌شده تبدیل می‌کند و ربات تلگرامتان را به‌عنوان کلید امن آن به کار می‌گیرد. بدون ثبت‌نام، بدون اجاره سرور — فقط دو توکن متعلق به خودتان.",
    welcome_f1_t: "رمزنگاری سرتاسری",
    welcome_f1_d: "هر بایت بین شما و Worker با AES-256-GCM مهر و موم می‌شود؛ حتی خود کلودفلر فقط داده رمزشده می‌بیند.",
    welcome_f2_t: "راه‌اندازی دو دقیقه‌ای",
    welcome_f2_d: "توکن کلودفلرتان را وارد کنید — برنامه خودکار Worker را می‌سازد و مستقر می‌کند.",
    welcome_f3_t: "ربات شما، کلید شما",
    welcome_f3_d: "ربات تلگرامی که مال خودتان است دسترسی را کنترل می‌کند و هشدار اتصال می‌فرستد.",
    get_started: "شروع کنید", already_setup: "قبلاً راه‌اندازی کرده‌اید؟ اتصال",

    cf_title: "اتصال حساب کلودفلر",
    cf_body: "آزادنت Worker رله را در حساب کلودفلر خودتان مستقر می‌کند. برای این کار فقط به یک توکن API با یک مجوز نیاز دارد: Workers Scripts (ویرایش).",
    cf_how_title: "نحوه ساخت توکن",
    cf_how_1: "روی «ساخت توکن کلودفلر» بزنید — فرم با مجوزهای از پیش تیک‌خورده باز می‌شود.",
    cf_how_2: "خلاصه را بررسی کنید (باید نوشته باشد: Account · Workers Scripts · Edit) و Create Token را بزنید.",
    cf_how_3: "توکن را کپی کنید (فقط یک بار نمایش داده می‌شود) و اینجا بچسبانید.",
    cf_create_token: "ساخت توکن کلودفلر",
    cf_warn_title: "مواظب توکن باشید",
    cf_warn_body: "این توکن فقط می‌تواند اسکریپت‌های Worker را مدیریت کند — هیچ چیز دیگری نه. باز هم مثل رمز عبور با آن رفتار کنید: هرگز به اشتراک نگذارید و در صورت تمایل بعد از راه‌اندازی آن را باطل کنید (Worker بدون آن هم کار می‌کند).",
    cf_token_label: "توکن API کلودفلر", cf_token_ph: "توکن API کلودفلر را اینجا بچسبانید",
    validate_continue: "بررسی و ادامه", back: "بازگشت", continue: "ادامه",

    bot_title: "ساخت ربات تلگرام",
    bot_body: "ربات هویت شما در آزادنت است: رله را باز می‌کند و هنگام اتصال دستگاه‌ها به شما اطلاع می‌دهد. فقط یک بار در تلگرام با BotFather آن را می‌سازید.",
    bot_how_title: "قدم‌به‌قدم",
    bot_how_1: "تلگرام را باز کنید و با @BotFather چت کنید.",
    bot_how_2: "دستور /newbot را بفرستید و نام و نام‌کاربری ربات را انتخاب کنید.",
    bot_how_3: "BotFather توکن ربات را می‌فرستد — آن را کپی کنید و پایین بچسبانید.",
    bot_open_botfather: "باز کردن @BotFather",
    bot_warn_title: "هشدارهای مهم",
    bot_warn_1: "هرگز توکن ربات را به کسی ندهید — هرکسی با آن کنترل ربات شما را دارد. آزادنت آن را فقط به‌صورت رمزشده روی همین دستگاه نگه می‌دارد.",
    bot_warn_2: "یک ربات اختصاصی برای آزادنت بسازید، نه رباتی که سرویس‌های دیگر دارد.",
    bot_warn_3: "ترافیک خودکار ممکن است محدودیت تلگرام (FLOOD_WAIT) را فعال کند. برنامه خودش را تنظیم می‌کند، اما استفاده سنگین ممکن است کند شود.",
    bot_warn_4: "ابزارهای دور زدن فیلترینگ ممکن است در کشور شما محدود باشد. قبل از استفاده قوانین محلی را بررسی کنید.",
    bot_token_label: "توکن ربات تلگرام", bot_token_ph: "123456789:AA...",

    deploy_title: "استقرار رله",
    deploy_body: "با یک کلیک: آزادنت کلید رمزنگاری شخصی شما را می‌سازد، Worker را آماده و روی کلودفلر مستقر می‌کند. کلید هرگز به‌صورت خوانا از این دستگاه خارج نمی‌شود.",
    summary_account: "حساب کلودفلر", summary_bot: "ربات تلگرام", summary_worker: "نام Worker",
    deploy_now: "استقرار الان",
    deploy_ok_title: "Worker مستقر شد", deploy_ok_body: "رله خصوصی شما فعال است:",
    deploy_fail_title: "استقرار ناموفق بود", copy: "کپی", copied: "کپی شد!",

    link_title: "اتصال ربات",
    link_body: "در آخر، ثابت کنید ربات مال شماست: رباتتان را در تلگرام باز کنید، Start (/start) را بزنید، بعد برگردید و دکمه پایین را بزنید.",
    link_how_title: "بعدش چه می‌شود",
    link_how_1: "آزادنت چت شما با ربات را پیدا و به این نصب متصل می‌کند.",
    link_how_2: "رباتتان هشدار اتصال را به همان چت می‌فرستد.",
    link_how_3: "هیچ شماره تلفن یا حسابی از دستگاه شما خارج نمی‌شود.",
    link_check: "بررسی /start", skip_later: "فعلاً رد شو",
    link_ok_title: "ربات متصل شد", link_fail_title: "هنوز متصل نشده",

    connect_title: "آماده‌اید",
    status_off: "متصل نیست", status_on: "متصل", status_connecting: "در حال اتصال…",
    connect: "اتصال", disconnect: "قطع اتصال",
    connect_socks_title: "پروکسی SOCKS5 محلی",
    connect_socks_body: "مرورگر یا برنامه‌هایتان را به این پروکسی وصل کنید. برای شروع سریع، پروکسی سیستم را روی آن بگذارید یا از افزونه تعویض پروکسی استفاده کنید.",
    connect_stats_title: "نشست",
    stat_worker: "رله", stat_bot: "ربات", stat_sessions: "اتصال‌های فعال", stat_traffic: "ترافیک",
    settings: "تنظیمات", run_setup_again: "اجرای دوباره راه‌اندازی",

    settings_title: "تنظیمات", settings_lang: "زبان", settings_socks: "آدرس SOCKS5",
    settings_theme: "پوسته", save: "ذخیره", reset_everything: "پاک‌کردن همه‌چیز",
    cancel: "انصراف", confirm: "تأیید",
    reset_title: "همه‌چیز پاک شود؟",
    reset_body: "توکن‌ها، کلید و تنظیمات این دستگاه حذف می‌شود. Worker کلودفلر شما حذف نمی‌شود — می‌توانید آن را از داشبورد کلودفلر بردارید.",

    err_cf_invalid: "کلودفلر توکن را نپذیرفت. بررسی کنید و دوباره تلاش کنید.",
    err_cf_network: "ارتباط با کلودفلر برقرار نشد. اینترنت را بررسی کنید.",
    err_bot_invalid: "تلگرام توکن ربات را نپذیرفت. بررسی کنید و دوباره تلاش کنید.",
    err_bot_pending: "توکن ربات ذخیره شد. پس از استقرار از طریق Worker بررسی می‌شود.",
    err_fill_token: "لطفاً اول توکن را بچسبانید.",
    err_not_ready: "اول راه‌اندازی را کامل کنید.",
    err_connect: "اتصال برقرار نشد. رله را بررسی کنید.",
    ok_cf: "توکن کلودفلر پذیرفته شد.", ok_bot: "توکن ربات پذیرفته شد.",
    ok_deploy: "Worker با موفقیت مستقر شد.", ok_link: "ربات با موفقیت متصل شد.",
    ok_connected: "متصل شد. برنامه‌ها را به پروکسی SOCKS5 محلی وصل کنید.",
    ok_disconnected: "قطع شد.",
  },
};

let LANG = localStorage.getItem("azadnet.lang") || "en";

function t(key) {
  const dict = I18N[LANG] || I18N.en;
  return dict[key] ?? I18N.en[key] ?? key;
}

function applyLang(lang) {
  if (!I18N[lang]) lang = "en";
  LANG = lang;
  localStorage.setItem("azadnet.lang", lang);
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "fa" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.getAttribute("data-i18n"));
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.placeholder = t(el.getAttribute("data-i18n-placeholder"));
  });
  const langBtn = document.getElementById("lang-btn");
  if (langBtn) langBtn.textContent = lang === "fa" ? "English" : "فارسی";
}
