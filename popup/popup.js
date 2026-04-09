const SETTINGS_KEY = "settings";
const RECENT_DECISIONS_KEY = "recentDecisions";

const DEFAULTS = {
  apiKey: "",
  autoAnalyze: true,
  autoReportScams: true,
  adblockOnSpam: true,
  backendCacheEnabled: false,
  backendBaseUrl: "http://localhost/sentinel-web-guard/api",
  backendSharedToken: "",
  scamThreshold: 80,
  spamThreshold: 70
};

document.addEventListener("DOMContentLoaded", async () => {
  await loadState();
  document
    .getElementById("settings-form")
    .addEventListener("submit", handleSave);
});

async function loadState() {
  const stored = await chrome.storage.local.get([SETTINGS_KEY, RECENT_DECISIONS_KEY]);
  const settings = { ...DEFAULTS, ...(stored[SETTINGS_KEY] || {}) };
  const decisions = Array.isArray(stored[RECENT_DECISIONS_KEY])
    ? stored[RECENT_DECISIONS_KEY]
    : [];

  document.getElementById("apiKey").value = settings.apiKey || "";
  document.getElementById("autoAnalyze").checked = Boolean(settings.autoAnalyze);
  document.getElementById("autoReportScams").checked = Boolean(settings.autoReportScams);
  document.getElementById("adblockOnSpam").checked = Boolean(settings.adblockOnSpam);
  document.getElementById("backendCacheEnabled").checked = Boolean(
    settings.backendCacheEnabled
  );
  document.getElementById("backendBaseUrl").value = settings.backendBaseUrl || "";
  document.getElementById("backendSharedToken").value = settings.backendSharedToken || "";
  document.getElementById("scamThreshold").value = settings.scamThreshold;
  document.getElementById("spamThreshold").value = settings.spamThreshold;

  renderHistory(decisions);
}

async function handleSave(event) {
  event.preventDefault();
  const form = new FormData(event.currentTarget);

  const next = {
    apiKey: String(form.get("apiKey") || "").trim(),
    autoAnalyze: document.getElementById("autoAnalyze").checked,
    autoReportScams: document.getElementById("autoReportScams").checked,
    adblockOnSpam: document.getElementById("adblockOnSpam").checked,
    backendCacheEnabled: document.getElementById("backendCacheEnabled").checked,
    backendBaseUrl: String(form.get("backendBaseUrl") || "").trim(),
    backendSharedToken: String(form.get("backendSharedToken") || "").trim(),
    scamThreshold: clampNumber(form.get("scamThreshold"), 80),
    spamThreshold: clampNumber(form.get("spamThreshold"), 70),
    model: "gpt-5.4-mini"
  };

  await chrome.storage.local.set({ [SETTINGS_KEY]: next });
  const status = document.getElementById("save-status");
  status.textContent = "Saved";
  setTimeout(() => {
    status.textContent = "";
  }, 1800);
}

function renderHistory(decisions) {
  const list = document.getElementById("history-list");
  list.innerHTML = "";

  if (!decisions.length) {
    const item = document.createElement("li");
    item.className = "history-item";
    item.innerHTML = '<p class="history-summary">No pages analyzed yet.</p>';
    list.appendChild(item);
    return;
  }

  for (const decision of decisions.slice(0, 6)) {
    const item = document.createElement("li");
    item.className = "history-item";
    item.innerHTML = `
      <div class="history-row">
        <span class="history-host">${escapeHtml(decision.hostname || "Unknown host")}</span>
        <span class="badge" data-kind="${escapeHtml(decision.category)}">${escapeHtml(
      decision.category
    )}</span>
      </div>
      <p class="history-meta">Score ${Number(decision.score || 0)} | ${new Date(
      decision.analyzedAt
    ).toLocaleString()}</p>
      <p class="history-summary">${escapeHtml(decision.summary || "")}</p>
    `;
    list.appendChild(item);
  }
}

function clampNumber(value, fallback) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) {
    return fallback;
  }
  return Math.max(1, Math.min(100, numeric));
}

function escapeHtml(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
