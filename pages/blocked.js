document.addEventListener("DOMContentLoaded", async () => {
  const params = new URLSearchParams(location.search);
  const blockedUrl = params.get("blockedUrl") || "";
  const incidentId = params.get("incidentId") || "";

  let incident = null;
  if (incidentId) {
    const response = await chrome.runtime.sendMessage({
      type: "GET_INCIDENT",
      id: incidentId
    });
    if (response?.ok) {
      incident = response.incident;
    }
  }

  document.getElementById("blocked-url").textContent = blockedUrl || incident?.url || "Unknown";
  document.getElementById("score").textContent = incident
    ? `${incident.score}/100`
    : "Unavailable";
  document.getElementById("summary").textContent =
    incident?.summary ||
    "Sentinel Web Guard blocked this page after a high-risk scam verdict.";
  document.getElementById("report-status").textContent = formatReportStatus(
    incident?.reportStatus
  );

  const reasons = document.getElementById("reasons");
  reasons.innerHTML = "";

  const reasonList = incident?.reasons?.length
    ? incident.reasons
    : ["The page crossed the scam block threshold and has been isolated."];

  for (const reason of reasonList) {
    const item = document.createElement("li");
    item.textContent = reason;
    reasons.appendChild(item);
  }

  document.getElementById("proceed-once").addEventListener("click", async () => {
    await chrome.runtime.sendMessage({ type: "ALLOW_ONCE", url: blockedUrl || incident?.url });
  });

  document.getElementById("open-report").addEventListener("click", async () => {
    await chrome.runtime.sendMessage({ type: "OPEN_REPORT_PAGE", kind: "scam" });
  });

  document.getElementById("go-back").addEventListener("click", () => {
    if (history.length > 1) {
      history.back();
      return;
    }
    window.close();
  });
});

function formatReportStatus(status) {
  switch (status) {
    case "submitted":
      return "Submitted";
    case "submitted_or_prompted":
      return "Submission attempted";
    case "form_filled_manual_confirmation":
      return "Form filled, confirmation may still be needed";
    case "opened_manual_confirmation":
      return "Opened for manual confirmation";
    case "queued":
      return "Queued";
    default:
      return "Not attempted";
  }
}
