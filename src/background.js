const SETTINGS_KEY = "settings";
const RECENT_DECISIONS_KEY = "recentDecisions";
const BLOCKED_HOSTS_KEY = "blockedHosts";
const BYPASS_HOSTS_KEY = "bypassHosts";
const ADBLOCK_STATE_KEY = "adblockState";
const REPORT_QUEUE_KEY = "reportQueue";

const MAX_RECENT_DECISIONS = 20;
const MAX_REQUEST_LOG = 80;
const ANALYSIS_DEBOUNCE_MS = 45000;
const BYPASS_MINUTES = 15;
const BLOCK_PAGE_PATH = "pages/blocked.html";
const SCAM_REPORT_URL = "https://www.google.com/safebrowsing/report_phish/";
const SPAM_REPORT_URL = "https://search.google.com/search-console/report-spam";
const OPENAI_URL = "https://api.openai.com/v1/responses";
const MODEL = "gpt-5.4-mini";

const DEFAULT_SETTINGS = {
  apiKey: "",
  autoAnalyze: true,
  autoReportScams: true,
  adblockOnSpam: true,
  backendCacheEnabled: false,
  backendBaseUrl: "http://localhost/sentinel-web-guard/api",
  backendSharedToken: "",
  backendLookupTimeoutMs: 1200,
  scamThreshold: 80,
  spamThreshold: 70,
  model: MODEL
};

const ADBLOCK_RULES = [
  {
    suffix: "core-ads",
    condition: {
      regexFilter:
        "^https?:\\/\\/([^\\/]+\\.)?(doubleclick\\.net|googlesyndication\\.com|googletagservices\\.com|googleadservices\\.com|adservice\\.google\\.com)\\/",
      resourceTypes: ["script", "image", "sub_frame", "xmlhttprequest"]
    }
  },
  {
    suffix: "native-ads",
    condition: {
      regexFilter:
        "^https?:\\/\\/([^\\/]+\\.)?(taboola\\.com|outbrain\\.com|mgid\\.com|revcontent\\.com|zemanta\\.com)\\/",
      resourceTypes: ["script", "image", "sub_frame", "xmlhttprequest"]
    }
  },
  {
    suffix: "tracker-ads",
    condition: {
      regexFilter:
        "^https?:\\/\\/([^\\/]+\\.)?(adnxs\\.com|criteo\\.com|rtbhouse\\.com|scorecardresearch\\.com|quantserve\\.com|pubmatic\\.com|rubiconproject\\.com)\\/",
      resourceTypes: ["script", "image", "sub_frame", "xmlhttprequest"]
    }
  }
];

const requestLogByTab = new Map();
const recentAnalysisByTab = new Map();
const analysisInFlightByTab = new Map();

chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get([
    SETTINGS_KEY,
    RECENT_DECISIONS_KEY,
    BLOCKED_HOSTS_KEY,
    BYPASS_HOSTS_KEY,
    ADBLOCK_STATE_KEY,
    REPORT_QUEUE_KEY
  ]);

  await chrome.storage.local.set({
    [SETTINGS_KEY]: { ...DEFAULT_SETTINGS, ...(current[SETTINGS_KEY] || {}) },
    [RECENT_DECISIONS_KEY]: current[RECENT_DECISIONS_KEY] || [],
    [BLOCKED_HOSTS_KEY]: current[BLOCKED_HOSTS_KEY] || {},
    [BYPASS_HOSTS_KEY]: current[BYPASS_HOSTS_KEY] || {},
    [ADBLOCK_STATE_KEY]:
      current[ADBLOCK_STATE_KEY] || { nextRuleId: 1000, hosts: {} },
    [REPORT_QUEUE_KEY]: current[REPORT_QUEUE_KEY] || []
  });
});

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.tabId < 0 || !details.url || !/^https?:/i.test(details.url)) {
      return;
    }

    if (details.type === "main_frame") {
      requestLogByTab.set(details.tabId, []);
    }

    const logs = requestLogByTab.get(details.tabId) || [];
    const entry = {
      time: Date.now(),
      url: truncateText(details.url, 180),
      method: details.method || "GET",
      type: details.type || "other",
      initiator: details.initiator || "",
      thirdParty: computeThirdParty(details.initiator, details.url)
    };
    logs.push(entry);

    if (logs.length > MAX_REQUEST_LOG) {
      logs.splice(0, logs.length - MAX_REQUEST_LOG);
    }

    requestLogByTab.set(details.tabId, logs);
  },
  { urls: ["<all_urls>"] }
);

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0 || !isAnalyzableUrl(details.url)) {
    return;
  }

  const blockedEntry = await shouldBlockNavigation(details.url);
  if (blockedEntry) {
    const blockedUrl = await buildBlockedPageUrl(
      details.url,
      blockedEntry.verdictId || ""
    );
    await chrome.tabs.update(details.tabId, { url: blockedUrl });
    return;
  }

  const settings = await getSettings();
  const cachedVerdict = await lookupBackendVerdict(details.url, settings, {
    timeoutMs: Math.min(settings.backendLookupTimeoutMs || 1200, 900),
    onlyScam: true
  });

  if (
    cachedVerdict &&
    cachedVerdict.category === "scam" &&
    cachedVerdict.score >= settings.scamThreshold
  ) {
    await persistDecision(cachedVerdict);
    await rememberBlockedHost(cachedVerdict, details.url);
    const blockedUrl = await buildBlockedPageUrl(details.url, cachedVerdict.id);
    await chrome.tabs.update(details.tabId, { url: blockedUrl });
  }
});

chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0 || !isAnalyzableUrl(details.url)) {
    return;
  }

  const settings = await getSettings();
  if (!settings.autoAnalyze) {
    return;
  }

  if (await isBypassed(details.url)) {
    return;
  }

  const marker = recentAnalysisByTab.get(details.tabId);
  if (
    marker &&
    marker.url === details.url &&
    Date.now() - marker.time < ANALYSIS_DEBOUNCE_MS
  ) {
    return;
  }

  recentAnalysisByTab.set(details.tabId, { url: details.url, time: Date.now() });
  void analyzeTab(details.tabId, details.url, settings);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  requestLogByTab.delete(tabId);
  recentAnalysisByTab.delete(tabId);
  analysisInFlightByTab.delete(tabId);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || !message.type) {
    return undefined;
  }

  if (message.type === "ALLOW_ONCE") {
    void allowOnce(message.url)
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message.type === "OPEN_REPORT_PAGE") {
    void chrome.tabs.create({ url: message.kind === "spam" ? SPAM_REPORT_URL : SCAM_REPORT_URL });
    sendResponse({ ok: true });
    return undefined;
  }

  if (message.type === "GET_INCIDENT") {
    void getIncident(message.id)
      .then((incident) => sendResponse({ ok: true, incident }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  return undefined;
});

async function analyzeTab(tabId, url, settings) {
  if (analysisInFlightByTab.get(tabId) === url) {
    return;
  }

  analysisInFlightByTab.set(tabId, url);

  try {
    const cachedVerdict = await lookupBackendVerdict(url, settings);
    if (cachedVerdict && cachedVerdict.category !== "safe") {
      await persistDecision(cachedVerdict);

      if (
        cachedVerdict.category === "scam" &&
        cachedVerdict.score >= settings.scamThreshold
      ) {
        await enforceScamDecision(tabId, url, cachedVerdict, settings, {
          skipReporting: true,
          skipBackendSync: true
        });
        return;
      }

      if (
        cachedVerdict.category === "spam" &&
        cachedVerdict.score >= settings.spamThreshold
      ) {
        await enforceSpamDecision(tabId, url, cachedVerdict, settings, {
          skipBackendSync: true
        });
        return;
      }
    }

    const [tab, contentSignals] = await Promise.all([
      chrome.tabs.get(tabId),
      requestContentSignals(tabId)
    ]);

    if (!tab || tab.url !== url || !contentSignals) {
      return;
    }

    const requestSummary = summarizeRequests(
      requestLogByTab.get(tabId) || [],
      url,
      contentSignals.injectedEvents || []
    );

    const localHeuristics = scoreLocally(contentSignals, requestSummary, url);
    let verdict;

    if (settings.apiKey) {
      try {
        verdict = await classifySiteWithOpenAI({
          settings,
          url,
          contentSignals,
          requestSummary,
          localHeuristics
        });
      } catch (error) {
        verdict = buildLocalVerdict(localHeuristics, url, error.message);
      }
    } else {
      verdict = buildLocalVerdict(localHeuristics, url, "OpenAI API key is not configured.");
    }

    const finalVerdict = finalizeVerdict(verdict, localHeuristics, url);
    await persistDecision(finalVerdict);
    await syncVerdictToBackend(finalVerdict, settings);

    if (
      finalVerdict.category === "scam" &&
      finalVerdict.score >= settings.scamThreshold
    ) {
      await enforceScamDecision(tabId, url, finalVerdict, settings);
      return;
    }

    if (
      finalVerdict.category === "spam" &&
      finalVerdict.score >= settings.spamThreshold
    ) {
      await enforceSpamDecision(tabId, url, finalVerdict, settings);
      return;
    }

    if (finalVerdict.category === "safe") {
      await clearSpamAdblockForHost(extractHostname(url));
    }
  } catch (error) {
    const fallbackVerdict = {
      id: crypto.randomUUID(),
      analyzedAt: new Date().toISOString(),
      url,
      hostname: extractHostname(url),
      category: "safe",
      score: 0,
      confidence: 0,
      summary: `Analysis failed: ${error.message}`,
      reasons: ["The extension could not complete cloud classification."],
      tactics: [],
      recommendedAction: "none",
      reportStatus: "not_attempted",
      source: "fallback"
    };
    await persistDecision(fallbackVerdict);
    await syncVerdictToBackend(fallbackVerdict, settings);
  } finally {
    analysisInFlightByTab.delete(tabId);
  }
}

async function requestContentSignals(tabId) {
  try {
    return await chrome.tabs.sendMessage(tabId, { type: "COLLECT_SIGNALS" });
  } catch (_error) {
    return null;
  }
}

function summarizeRequests(requests, pageUrl, injectedEvents) {
  const recent = requests.filter((entry) => Date.now() - entry.time < 60000);
  const thirdParty = recent.filter((entry) => computeThirdParty(pageUrl, entry.url));
  const postRequests = recent.filter(
    (entry) => entry.method === "POST" || entry.method === "PUT"
  );
  const injectedThirdParty = (injectedEvents || []).filter((event) => event.thirdParty);
  const suspiciousInjected = injectedThirdParty.filter(
    (event) => event.suspiciousDestination
  );

  return {
    totalRequests: recent.length,
    thirdPartyRequests: thirdParty.length,
    thirdPartyPosts: postRequests.filter((entry) =>
      computeThirdParty(pageUrl, entry.url)
    ).length,
    thirdPartyXhrOrFetch: injectedThirdParty.filter((event) =>
      ["fetch", "xhr"].includes(event.kind)
    ).length,
    thirdPartyRequestSamples: thirdParty
      .slice(-6)
      .map((entry) => `${entry.method} ${entry.type} ${truncateText(entry.url, 100)}`),
    sensitiveSubmissionSamples: injectedThirdParty
      .filter((event) => event.containsSensitiveFields)
      .slice(-4),
    suspiciousRequestsAfterSensitiveInput: suspiciousInjected.filter(
      (event) => event.afterSensitiveInteraction && ["fetch", "xhr"].includes(event.kind)
    ).length,
    suspiciousSensitiveFormSubmissions: suspiciousInjected.filter(
      (event) => event.kind === "form-submit" && event.containsSensitiveFields
    ).length,
    suspiciousDestinationHosts: uniqueStrings(
      suspiciousInjected.map((event) => event.hostname).filter(Boolean)
    ).slice(0, 6),
    suspiciousDestinationSamples: suspiciousInjected
      .slice(-6)
      .map((event) =>
        `${event.kind} ${event.method || "GET"} ${truncateText(event.url, 100)}`
      ),
    pageHost: extractHostname(pageUrl)
  };
}

function scoreLocally(signals, requestSummary, pageUrl) {
  const reasons = [];
  let scamScore = 0;
  let spamScore = 0;
  let hardBlock = false;
  const suspiciousHosts = requestSummary.suspiciousDestinationHosts || [];
  const impersonationBrands = signals.brandSignals?.impersonationBrands || [];

  if (signals.brandSignals?.impersonationCount > 0) {
    scamScore += 38;
    reasons.push(
      `Brand/domain mismatch detected: ${impersonationBrands
        .map((item) => `${item.brand} should resolve to ${item.expectedDomains.join("/")}`)
        .join("; ")}.`
    );
  }

  if (
    signals.brandSignals?.impersonationCount > 0 &&
    signals.heuristics.communityVerificationLanguage
  ) {
    scamScore += 24;
    reasons.push(
      "Brand impersonation is combined with verify/login/community wording."
    );
  }

  if (
    signals.brandSignals?.impersonationCount > 0 &&
    signals.scriptSummary?.obfuscatedInlineScriptCount > 0
  ) {
    scamScore += 18;
    reasons.push(
      "The page combines brand impersonation with heavily obfuscated inline scripts."
    );
  }

  if (
    signals.brandSignals?.impersonationCount > 0 &&
    signals.heuristics.communityVerificationLanguage &&
    signals.scriptSummary?.maxInlineScriptLength >= 30000
  ) {
    scamScore = Math.max(scamScore, 90);
    hardBlock = true;
    reasons.push(
      "A known brand is impersonated on a verify/login page with a very large obfuscated script payload."
    );
  }

  if (signals.formSummary.thirdPartySensitiveActionCount > 0) {
    scamScore += 55;
    reasons.push("Sensitive form fields submit to a third-party action URL.");
  }

  if (signals.formSummary.suspiciousSensitiveDestinationCount > 0) {
    scamScore += 20;
    reasons.push(
      `Sensitive forms target untrusted third-party hosts: ${suspiciousHosts.join(", ") || "unknown host"}.`
    );
  }

  if (
    signals.formSummary.paymentFieldCount > 0 &&
    signals.formSummary.suspiciousSensitiveDestinationCount > 0
  ) {
    scamScore = Math.max(scamScore, 92);
    hardBlock = true;
    reasons.push(
      "Payment fields are routed to an untrusted third-party destination."
    );
  }

  if (
    signals.formSummary.passwordFieldCount > 0 &&
    signals.formSummary.suspiciousSensitiveDestinationCount > 0 &&
    signals.formSummary.trustedSensitiveDestinationCount === 0
  ) {
    scamScore = Math.max(scamScore, 88);
    hardBlock = true;
    reasons.push(
      "Password or login fields are routed to an untrusted third-party destination."
    );
  }

  if (
    signals.formSummary.paymentFieldCount > 0 &&
    requestSummary.thirdPartyXhrOrFetch > 0
  ) {
    scamScore += 25;
    reasons.push(
      "Payment-related inputs appear alongside third-party XHR/fetch requests."
    );
  }

  if (
    signals.formSummary.passwordFieldCount > 0 &&
    signals.heuristics.urgentSecurityLanguage
  ) {
    scamScore += 18;
    reasons.push("Password collection is paired with urgent security language.");
  }

  if (signals.pageMetrics.adElementCount >= 14) {
    spamScore += 30;
    reasons.push("The page contains a high number of ad-like elements.");
  }

  if (signals.pageMetrics.fixedOverlayCount >= 2) {
    spamScore += 15;
    reasons.push("The page uses multiple fixed overlays or sticky interruptions.");
  }

  if (
    signals.pageMetrics.wordCount < 250 &&
    signals.pageMetrics.externalLinkCount > 30
  ) {
    spamScore += 22;
    reasons.push("The content looks thin relative to its outbound link volume.");
  }

  if (signals.heuristics.aggressiveMonetizationLanguage) {
    spamScore += 12;
    reasons.push("The page uses ad-arbitrage or download bait language.");
  }

  if (
    extractHostname(pageUrl) &&
    signals.formSummary.paymentFieldCount > 0 &&
    requestSummary.thirdPartyPosts > 0
  ) {
    scamScore += 12;
    reasons.push("Third-party POST traffic appears during a payment flow.");
  }

  if (requestSummary.suspiciousRequestsAfterSensitiveInput > 0) {
    scamScore += 26;
    reasons.push(
      "The page sends suspicious third-party requests right after sensitive field interaction."
    );
  }

  if (requestSummary.suspiciousSensitiveFormSubmissions > 0) {
    scamScore = Math.max(scamScore, 90);
    hardBlock = true;
    reasons.push(
      "A sensitive form submission is routed to an untrusted third-party host."
    );
  }

  return {
    scamScore: clamp(scamScore, 0, 100),
    spamScore: clamp(spamScore, 0, 100),
    hardBlock,
    suspiciousHosts,
    reasons
  };
}

function buildLocalVerdict(localHeuristics, url, errorMessage = "") {
  let category = "safe";
  let score = 0;
  let recommendedAction = "none";

  if (localHeuristics.hardBlock || localHeuristics.scamScore >= 80) {
    category = "scam";
    score = localHeuristics.scamScore;
    recommendedAction = "block_and_report";
  } else if (localHeuristics.spamScore >= 70) {
    category = "spam";
    score = localHeuristics.spamScore;
    recommendedAction = "enhanced_adblock";
  } else {
    score = Math.max(localHeuristics.scamScore, localHeuristics.spamScore);
  }

  const reasons = [...localHeuristics.reasons];
  if (errorMessage) {
    reasons.push(truncateText(errorMessage, 140));
  }

  let summary = "Local heuristics did not find a blocking signal.";
  if (category === "scam") {
    summary = "Local routing heuristics detected a high-risk sensitive-data destination.";
  } else if (category === "spam") {
    summary = "Local heuristics detected aggressive ad/spam characteristics.";
  }

  return {
    category,
    score,
    confidence: clamp(score, 25, 90),
    summary,
    reasons: uniqueStrings(reasons).slice(0, 6),
    tactics:
      category === "scam"
        ? uniqueStrings([
            "sensitive_data_reroute",
            "untrusted_destination",
            localHeuristics.hardBlock ? "brand_impersonation" : ""
          ])
        : category === "spam"
          ? ["aggressive_ads", "thin_content"]
          : [],
    recommendedAction,
    reportWorthy: category === "scam",
    source: "local"
  };
}

async function classifySiteWithOpenAI({
  settings,
  url,
  contentSignals,
  requestSummary,
  localHeuristics
}) {
  const systemPrompt = [
    "You are a browser safety classifier.",
    "Classify the page into exactly one category: safe, scam, or spam.",
    "Use scam for phishing, fake checkout pages, credential theft, brand impersonation, or suspicious sensitive-data exfiltration.",
    "Use spam for aggressive advertising, SEO junk, low-value or scraped content, ad arbitrage, or intrusive monetization.",
    "Be conservative. If evidence is mixed or weak, prefer safe or spam over scam.",
    "Return JSON only with this schema:",
    '{"category":"safe|scam|spam","score":0,"confidence":0,"summary":"","reasons":[""],"tactics":[""],"recommendedAction":"none|block_and_report|enhanced_adblock","reportWorthy":false}'
  ].join(" ");

  const payload = {
    model: settings.model || MODEL,
    reasoning: { effort: "low" },
    max_output_tokens: 700,
    input: [
      {
        role: "system",
        content: [{ type: "input_text", text: systemPrompt }]
      },
      {
        role: "user",
        content: [
          {
            type: "input_text",
            text: JSON.stringify(
              {
                page: {
                  url,
                  hostname: extractHostname(url),
                  title: contentSignals.title,
                  headings: contentSignals.headings,
                  textSample: contentSignals.textSample,
                  metaDescription: contentSignals.metaDescription
                },
                forms: contentSignals.formSummary,
                visual: contentSignals.pageMetrics,
                scripts: contentSignals.scriptSummary,
                brandSignals: contentSignals.brandSignals,
                heuristics: contentSignals.heuristics,
                injectedEvents: contentSignals.injectedEvents.slice(-10),
                requestSummary,
                localHeuristics
              },
              null,
              2
            )
          }
        ]
      }
    ]
  };

  const response = await fetch(OPENAI_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${settings.apiKey}`
    },
    body: JSON.stringify(payload)
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`OpenAI request failed (${response.status}): ${errorText}`);
  }

  const data = await response.json();
  const outputText = extractResponseText(data);
  const parsed = parseJsonObject(outputText);

  return {
    category: normalizeCategory(parsed.category),
    score: clamp(Number(parsed.score) || 0, 0, 100),
    confidence: clamp(Number(parsed.confidence) || 0, 0, 100),
    summary: truncateText(parsed.summary || "No summary returned.", 220),
    reasons: Array.isArray(parsed.reasons)
      ? parsed.reasons.slice(0, 5).map((item) => truncateText(String(item), 140))
      : [],
    tactics: Array.isArray(parsed.tactics)
      ? parsed.tactics.slice(0, 6).map((item) => truncateText(String(item), 60))
      : [],
    recommendedAction: normalizeAction(parsed.recommendedAction),
    reportWorthy: Boolean(parsed.reportWorthy),
    source: "openai"
  };
}

function finalizeVerdict(verdict, localHeuristics, url) {
  const scamBias = Math.max(
    verdict.category === "scam" ? verdict.score : 0,
    localHeuristics.scamScore
  );
  const spamBias = Math.max(
    verdict.category === "spam" ? verdict.score : 0,
    localHeuristics.spamScore
  );

  let category = verdict.category;
  let score = verdict.score;
  let recommendedAction = verdict.recommendedAction;

  if ((localHeuristics.hardBlock || localHeuristics.scamScore >= 80) && scamBias >= spamBias) {
    category = "scam";
    score = scamBias;
    recommendedAction = "block_and_report";
  } else if (localHeuristics.spamScore >= 70 && spamBias > scamBias) {
    category = "spam";
    score = spamBias;
    recommendedAction = "enhanced_adblock";
  }

  return {
    id: crypto.randomUUID(),
    analyzedAt: new Date().toISOString(),
    url,
    hostname: extractHostname(url),
    category,
    score,
    confidence: verdict.confidence,
    summary: verdict.summary,
    reasons: uniqueStrings([...verdict.reasons, ...localHeuristics.reasons]).slice(0, 6),
    tactics: uniqueStrings(verdict.tactics),
    recommendedAction,
    reportStatus: "not_attempted",
    reportWorthy: verdict.reportWorthy || category === "scam",
    source: verdict.source
  };
}

async function enforceScamDecision(tabId, url, verdict, settings, options = {}) {
  const hostname = extractHostname(url);
  await rememberBlockedHost(verdict, url);

  if (settings.autoReportScams && !options.skipReporting) {
    verdict.reportStatus = "queued";
    await updateDecision(verdict);
    verdict.reportStatus = await attemptGoogleReport(url, verdict);
    await updateDecision(verdict);
  }

  if (!options.skipBackendSync) {
    await syncVerdictToBackend(verdict, settings);
  }

  const blockedUrl = await buildBlockedPageUrl(url, verdict.id);
  await chrome.tabs.update(tabId, { url: blockedUrl });

  await chrome.notifications.create(`scam-${verdict.id}`, {
    type: "basic",
    title: "Scam site blocked",
    message: `${hostname} was blocked after a high-risk verdict.`,
    iconUrl:
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9pVl4i8AAAAASUVORK5CYII="
  });
}

async function enforceSpamDecision(tabId, url, verdict, settings, options = {}) {
  if (!settings.adblockOnSpam) {
    return;
  }

  const hostname = extractHostname(url);
  await enableAdblockForHost(hostname);
  await chrome.scripting.insertCSS({
    target: { tabId },
    files: ["styles/enhanced-adblock.css"]
  });

  await chrome.notifications.create(`spam-${verdict.id}`, {
    type: "basic",
    title: "Enhanced Adblock Enabled",
    message: `Aggressive ads were detected on ${hostname}.`,
    iconUrl:
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9pVl4i8AAAAASUVORK5CYII="
  });

  if (!options.skipBackendSync) {
    await syncVerdictToBackend(verdict, settings);
  }
}

async function enableAdblockForHost(hostname) {
  const state = await getStoredObject(ADBLOCK_STATE_KEY, {
    nextRuleId: 1000,
    hosts: {}
  });

  const existingIds = state.hosts[hostname] || [];
  const ruleIds = [];
  const addRules = [];

  for (const template of ADBLOCK_RULES) {
    const ruleId = state.nextRuleId++;
    ruleIds.push(ruleId);
    addRules.push({
      id: ruleId,
      priority: 1,
      action: { type: "block" },
      condition: {
        ...template.condition,
        initiatorDomains: [hostname]
      }
    });
  }

  state.hosts[hostname] = ruleIds;
  await chrome.declarativeNetRequest.updateSessionRules({
    addRules,
    removeRuleIds: existingIds
  });
  await chrome.storage.local.set({ [ADBLOCK_STATE_KEY]: state });
}

async function clearSpamAdblockForHost(hostname) {
  if (!hostname) {
    return;
  }

  const state = await getStoredObject(ADBLOCK_STATE_KEY, {
    nextRuleId: 1000,
    hosts: {}
  });

  const existingIds = state.hosts[hostname];
  if (!existingIds || existingIds.length === 0) {
    return;
  }

  delete state.hosts[hostname];
  await chrome.declarativeNetRequest.updateSessionRules({
    addRules: [],
    removeRuleIds: existingIds
  });
  await chrome.storage.local.set({ [ADBLOCK_STATE_KEY]: state });
}

async function attemptGoogleReport(url, verdict) {
  const queue = await getStoredArray(REPORT_QUEUE_KEY);
  queue.unshift({
    id: verdict.id,
    url,
    queuedAt: new Date().toISOString(),
    status: "queued"
  });
  await chrome.storage.local.set({
    [REPORT_QUEUE_KEY]: queue.slice(0, MAX_RECENT_DECISIONS)
  });

  const reportTab = await chrome.tabs.create({ url: SCAM_REPORT_URL, active: false });

  let status = "opened_manual_confirmation";
  for (let attempt = 0; attempt < 8; attempt += 1) {
    await wait(800);
    try {
      const [result] = await chrome.scripting.executeScript({
        target: { tabId: reportTab.id },
        args: [url],
        func: (targetUrl) => {
          const candidates = Array.from(document.querySelectorAll("input, textarea"));
          const labelText = (element) =>
            [
              element.name || "",
              element.id || "",
              element.placeholder || "",
              element.ariaLabel || "",
              Array.from(element.labels || [])
                .map((label) => label.innerText || "")
                .join(" ")
            ]
              .join(" ")
              .toLowerCase();

          const urlField = candidates.find((element) => {
            const descriptor = labelText(element);
            return element.type === "url" || /url|link|website|page/.test(descriptor);
          });

          if (!urlField) {
            return { status: "waiting_for_form" };
          }

          urlField.focus();
          urlField.value = targetUrl;
          urlField.dispatchEvent(new Event("input", { bubbles: true }));
          urlField.dispatchEvent(new Event("change", { bubbles: true }));

          const detailField = candidates.find((element) => {
            if (element === urlField) {
              return false;
            }
            const descriptor = labelText(element);
            return /detail|reason|comment|description/.test(descriptor);
          });

          if (detailField) {
            detailField.focus();
            detailField.value =
              "This page appears to be a scam or phishing page that collects sensitive data.";
            detailField.dispatchEvent(new Event("input", { bubbles: true }));
            detailField.dispatchEvent(new Event("change", { bubbles: true }));
          }

          const submitButton = Array.from(
            document.querySelectorAll("button, [role='button'], input[type='submit']")
          ).find((element) =>
            /submit|report|send/i.test(
              (element.innerText || element.value || element.ariaLabel || "").trim()
            )
          );

          if (!submitButton) {
            return { status: "form_filled_manual_confirmation" };
          }

          submitButton.click();
          const bodyText = (document.body?.innerText || "").toLowerCase();
          if (/thank|submitted|received/.test(bodyText)) {
            return { status: "submitted" };
          }
          return { status: "submitted_or_prompted" };
        }
      });

      status = result?.result?.status || status;
      if (
        ["submitted", "submitted_or_prompted", "form_filled_manual_confirmation"].includes(
          status
        )
      ) {
        break;
      }
    } catch (_error) {
      status = "opened_manual_confirmation";
    }
  }

  return status;
}

async function rememberBlockedHost(verdict, url) {
  const hostname = extractHostname(url);
  if (!hostname) {
    return;
  }

  const blockedHosts = await getStoredObject(BLOCKED_HOSTS_KEY, {});
  blockedHosts[hostname] = {
    verdictId: verdict.id,
    blockedAt: Date.now(),
    lastUrl: url
  };
  await chrome.storage.local.set({ [BLOCKED_HOSTS_KEY]: blockedHosts });
}

async function lookupBackendVerdict(url, settings, options = {}) {
  if (!settings.backendCacheEnabled || !settings.backendBaseUrl) {
    return null;
  }

  const baseUrl = normalizeBackendBaseUrl(settings.backendBaseUrl);
  if (!baseUrl) {
    return null;
  }

  const hostname = extractHostname(url);
  if (!hostname) {
    return null;
  }

  try {
    const params = new URLSearchParams({
      url,
      hostname
    });
    const response = await fetchWithTimeout(
      `${baseUrl}/lookup.php?${params.toString()}`,
      {
        method: "GET",
        headers: buildBackendHeaders(settings)
      },
      options.timeoutMs || settings.backendLookupTimeoutMs || 1200
    );

    if (!response.ok) {
      return null;
    }

    const payload = await response.json();
    if (!payload?.found || !payload?.verdict) {
      return null;
    }

    const verdict = normalizeBackendVerdict(payload.verdict, url);
    if (!verdict) {
      return null;
    }

    if (options.onlyScam && verdict.category !== "scam") {
      return null;
    }

    return verdict;
  } catch (_error) {
    return null;
  }
}

async function syncVerdictToBackend(verdict, settings) {
  if (!settings.backendCacheEnabled || !settings.backendBaseUrl) {
    return false;
  }

  const baseUrl = normalizeBackendBaseUrl(settings.backendBaseUrl);
  if (!baseUrl) {
    return false;
  }

  try {
    const response = await fetchWithTimeout(
      `${baseUrl}/upsert.php`,
      {
        method: "POST",
        headers: {
          ...buildBackendHeaders(settings),
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          id: verdict.id,
          url: verdict.url,
          hostname: verdict.hostname || extractHostname(verdict.url),
          category: verdict.category,
          score: verdict.score,
          confidence: verdict.confidence,
          summary: verdict.summary,
          reasons: verdict.reasons || [],
          tactics: verdict.tactics || [],
          recommendedAction: verdict.recommendedAction || "none",
          reportStatus: verdict.reportStatus || "not_attempted",
          reportWorthy: Boolean(verdict.reportWorthy),
          source: verdict.source || "unknown",
          analyzedAt: verdict.analyzedAt || new Date().toISOString()
        })
      },
      1800
    );

    return response.ok;
  } catch (_error) {
    return false;
  }
}

function normalizeBackendVerdict(verdict, fallbackUrl) {
  const category = normalizeCategory(verdict.category);
  if (!category) {
    return null;
  }

  return {
    id: String(verdict.id || crypto.randomUUID()),
    analyzedAt: verdict.analyzedAt || new Date().toISOString(),
    url: verdict.url || fallbackUrl,
    hostname: verdict.hostname || extractHostname(verdict.url || fallbackUrl),
    category,
    score: clamp(Number(verdict.score) || 0, 0, 100),
    confidence: clamp(Number(verdict.confidence) || 0, 0, 100),
    summary: truncateText(verdict.summary || "Cached verdict loaded from backend.", 220),
    reasons: Array.isArray(verdict.reasons)
      ? verdict.reasons.map((item) => truncateText(String(item), 140)).slice(0, 6)
      : [],
    tactics: Array.isArray(verdict.tactics)
      ? verdict.tactics.map((item) => truncateText(String(item), 60)).slice(0, 6)
      : [],
    recommendedAction: normalizeAction(verdict.recommendedAction),
    reportStatus: String(verdict.reportStatus || "not_attempted"),
    reportWorthy: Boolean(verdict.reportWorthy),
    source: verdict.source ? `backend:${verdict.source}` : "backend:cache"
  };
}

function buildBackendHeaders(settings) {
  const headers = {};
  if (settings.backendSharedToken) {
    headers["X-Sentinel-Token"] = settings.backendSharedToken;
  }
  return headers;
}

function normalizeBackendBaseUrl(value) {
  const normalized = String(value || "").trim().replace(/\/+$/, "");
  if (!normalized) {
    return "";
  }

  try {
    const parsed = new URL(normalized);
    if (!/^https?:$/i.test(parsed.protocol)) {
      return "";
    }
    return parsed.toString().replace(/\/+$/, "");
  } catch (_error) {
    return "";
  }
}

async function fetchWithTimeout(resource, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(resource, {
      ...init,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
}

async function shouldBlockNavigation(url) {
  const hostname = extractHostname(url);
  if (!hostname) {
    return null;
  }

  if (await isBypassed(url)) {
    return null;
  }

  const blockedHosts = await getStoredObject(BLOCKED_HOSTS_KEY, {});
  return blockedHosts[hostname] || null;
}

async function buildBlockedPageUrl(url, incidentId = "") {
  const params = new URLSearchParams({
    blockedUrl: url
  });
  if (incidentId) {
    params.set("incidentId", incidentId);
  }
  return `${chrome.runtime.getURL(BLOCK_PAGE_PATH)}?${params.toString()}`;
}

async function allowOnce(url) {
  const hostname = extractHostname(url);
  const bypassHosts = await getStoredObject(BYPASS_HOSTS_KEY, {});
  bypassHosts[hostname] = Date.now() + BYPASS_MINUTES * 60 * 1000;
  await chrome.storage.local.set({ [BYPASS_HOSTS_KEY]: bypassHosts });

  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (activeTab?.id) {
    await chrome.tabs.update(activeTab.id, { url });
  }
}

async function isBypassed(url) {
  const hostname = extractHostname(url);
  if (!hostname) {
    return false;
  }

  const bypassHosts = await getStoredObject(BYPASS_HOSTS_KEY, {});
  const expiresAt = bypassHosts[hostname];
  if (!expiresAt) {
    return false;
  }

  if (Date.now() > expiresAt) {
    delete bypassHosts[hostname];
    await chrome.storage.local.set({ [BYPASS_HOSTS_KEY]: bypassHosts });
    return false;
  }

  return true;
}

async function persistDecision(verdict) {
  const items = await getStoredArray(RECENT_DECISIONS_KEY);
  const next = [verdict, ...items.filter((item) => item.id !== verdict.id)].slice(
    0,
    MAX_RECENT_DECISIONS
  );
  await chrome.storage.local.set({ [RECENT_DECISIONS_KEY]: next });
}

async function updateDecision(verdict) {
  const items = await getStoredArray(RECENT_DECISIONS_KEY);
  const next = items.map((item) => (item.id === verdict.id ? verdict : item));
  await chrome.storage.local.set({ [RECENT_DECISIONS_KEY]: next });
}

async function getIncident(id) {
  const items = await getStoredArray(RECENT_DECISIONS_KEY);
  return items.find((item) => item.id === id) || null;
}

async function getSettings() {
  const stored = await chrome.storage.local.get(SETTINGS_KEY);
  return { ...DEFAULT_SETTINGS, ...(stored[SETTINGS_KEY] || {}) };
}

async function getStoredObject(key, fallback) {
  const stored = await chrome.storage.local.get(key);
  return stored[key] || fallback;
}

async function getStoredArray(key) {
  const stored = await chrome.storage.local.get(key);
  return Array.isArray(stored[key]) ? stored[key] : [];
}

function extractResponseText(data) {
  if (typeof data.output_text === "string" && data.output_text) {
    return data.output_text;
  }

  const chunks = [];
  for (const item of data.output || []) {
    for (const content of item.content || []) {
      if (typeof content.text === "string") {
        chunks.push(content.text);
      }
    }
  }
  return chunks.join("\n").trim();
}

function parseJsonObject(text) {
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) {
    throw new Error("No JSON object returned by model.");
  }
  return JSON.parse(text.slice(start, end + 1));
}

function normalizeCategory(value) {
  const normalized = String(value || "").toLowerCase();
  if (normalized === "scam" || normalized === "spam" || normalized === "safe") {
    return normalized;
  }
  return "safe";
}

function normalizeAction(value) {
  const normalized = String(value || "").toLowerCase();
  if (normalized === "block_and_report") {
    return "block_and_report";
  }
  if (normalized === "enhanced_adblock") {
    return "enhanced_adblock";
  }
  return "none";
}

function extractHostname(value) {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch (_error) {
    return "";
  }
}

function computeThirdParty(sourceUrl, targetUrl) {
  const sourceHost = extractHostname(sourceUrl);
  const targetHost = extractHostname(targetUrl);
  if (!sourceHost || !targetHost) {
    return false;
  }
  return getRegistrableDomain(sourceHost) !== getRegistrableDomain(targetHost);
}

function getRegistrableDomain(hostname) {
  const parts = String(hostname || "")
    .split(".")
    .filter(Boolean);
  if (parts.length <= 2) {
    return parts.join(".");
  }
  return parts.slice(-2).join(".");
}

function isAnalyzableUrl(url) {
  return (
    /^https?:/i.test(url) &&
    !url.startsWith(chrome.runtime.getURL("")) &&
    !url.includes("chrome.google.com/webstore")
  );
}

function uniqueStrings(items) {
  return [...new Set((items || []).filter(Boolean))];
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

function truncateText(value, maxLength) {
  const text = String(value || "").trim();
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength - 3)}...`;
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
