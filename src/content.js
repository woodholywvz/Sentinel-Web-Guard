(function () {
  const INJECTED_EVENT_SOURCE = "sentinel-web-guard";
  const injectedEvents = [];
  const maxInjectedEvents = 50;
  const TRUSTED_PAYMENT_HOSTS = [
    "2checkout.com",
    "adyen.com",
    "braintreepayments.com",
    "checkout.com",
    "klarna.com",
    "paypal.com",
    "shopify.com",
    "squareup.com",
    "stripe.com",
    "worldpay.com"
  ];
  const TRUSTED_AUTH_HOSTS = [
    "apple.com",
    "auth0.com",
    "github.com",
    "google.com",
    "microsoft.com",
    "okta.com"
  ];
  const KNOWN_BRANDS = {
    apple: ["apple.com"],
    discord: ["discord.com", "discord.gg"],
    faceit: ["faceit.com"],
    google: ["google.com"],
    microsoft: ["microsoft.com"],
    paypal: ["paypal.com"],
    riot: ["riotgames.com"],
    steam: ["steamcommunity.com", "steampowered.com"],
    twitch: ["twitch.tv"]
  };
  const HEURISTIC_PATTERN_MATRIX = [
    [
      "verify your account",
      "suspended",
      "security alert",
      "confirm immediately",
      "unusual activity",
      "act now"
    ],
    [
      "download now",
      "best casinos",
      "instant access",
      "sponsored content",
      "promoted",
      "unlock now",
      "earn today"
    ],
    [
      "call now",
      "technical support",
      "windows support",
      "apple support",
      "microsoft support"
    ],
    [
      "verify",
      "verification",
      "community",
      "club",
      "tournament",
      "join",
      "login",
      "sign in",
      "steam",
      "discord",
      "faceit",
      "reward",
      "drop",
      "skin"
    ]
  ];
  const [
    URGENT_SECURITY_PATTERNS,
    AGGRESSIVE_MONETIZATION_PATTERNS,
    FAKE_SUPPORT_PATTERNS,
    COMMUNITY_VERIFICATION_PATTERNS
  ] = HEURISTIC_PATTERN_MATRIX;

  injectPageScript();
  window.addEventListener("message", handleInjectedMessage);

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || message.type !== "COLLECT_SIGNALS") {
      return undefined;
    }

    try {
      sendResponse(collectSignals());
    } catch (error) {
      sendResponse({
        title: document.title,
        headings: [],
        textSample: "",
        metaDescription: "",
        formSummary: {
          passwordFieldCount: 0,
          paymentFieldCount: 0,
          thirdPartySensitiveActionCount: 0
        },
        pageMetrics: {
          wordCount: 0,
          linkCount: 0,
          externalLinkCount: 0,
          adElementCount: 0,
          fixedOverlayCount: 0,
          iframeCount: 0,
          thirdPartyIframeCount: 0
        },
        scriptSummary: {
          inlineScriptCount: 0,
          obfuscatedInlineScriptCount: 0,
          maxInlineScriptLength: 0,
          externalScriptHosts: []
        },
        brandSignals: {
          detectedBrands: [],
          impersonationCount: 0,
          impersonationBrands: []
        },
        heuristics: {},
        injectedEvents: [],
        error: error.message
      });
    }

    return undefined;
  });

  function handleInjectedMessage(event) {
    if (event.source !== window || !event.data || event.data.source !== INJECTED_EVENT_SOURCE) {
      return;
    }

    injectedEvents.push({
      ...event.data.payload,
      time: Date.now()
    });

    if (injectedEvents.length > maxInjectedEvents) {
      injectedEvents.splice(0, injectedEvents.length - maxInjectedEvents);
    }
  }

  function injectPageScript() {
    const existing = document.documentElement.querySelector(
      "script[data-sentinel-injected='true']"
    );
    if (existing) {
      return;
    }

    const script = document.createElement("script");
    script.dataset.sentinelInjected = "true";
    script.src = chrome.runtime.getURL("src/injected.js");
    script.async = false;
    script.addEventListener("load", () => script.remove(), { once: true });
    script.addEventListener("error", () => script.remove(), { once: true });
    (document.head || document.documentElement).appendChild(script);
  }

  function collectSignals() {
    const forms = Array.from(document.forms || []);
    const links = Array.from(document.links || []);
    const iframes = Array.from(document.querySelectorAll("iframe"));
    const adSelectors = [
      "[id*='ad-']",
      "[class*=' ad-']",
      "[class^='ad-']",
      "[class*='sponsor']",
      "[class*='banner']",
      "[data-ad]",
      "iframe[src*='doubleclick']",
      "iframe[src*='googlesyndication']",
      "iframe[src*='taboola']",
      "iframe[src*='outbrain']"
    ];
    const adElements = uniqueElements(
      adSelectors.flatMap((selector) => Array.from(document.querySelectorAll(selector)))
    );
    const fixedElements = Array.from(document.querySelectorAll("body *")).filter((element) => {
      const style = getComputedStyle(element);
      if (style.position !== "fixed" || style.display === "none" || style.visibility === "hidden") {
        return false;
      }
      const rect = element.getBoundingClientRect();
      return rect.width > 180 && rect.height > 60;
    });

    const externalLinkCount = links.filter((link) => isExternalUrl(link.href)).length;
    const thirdPartyIframeCount = iframes.filter((frame) => isExternalUrl(frame.src)).length;
    const textSample = collectReadableText();
    const wordCount = textSample.split(/\s+/).filter(Boolean).length;
    const metaDescription =
      document.querySelector("meta[name='description']")?.getAttribute("content") || "";
    const headings = Array.from(document.querySelectorAll("h1, h2, h3"))
      .map((node) => normalizeWhitespace(node.textContent))
      .filter(Boolean)
      .slice(0, 10);
    const scriptSummary = summarizeScripts();
    const brandSignals = detectBrandSignals({
      hostname: location.hostname,
      title: document.title,
      headings,
      textSample
    });

    const formSummary = summarizeForms(forms);
    const combinedContext = `${document.title} ${headings.join(" ")} ${textSample}`;
    const heuristics = {
      urgentSecurityLanguage: containsPattern(textSample, URGENT_SECURITY_PATTERNS),
      aggressiveMonetizationLanguage: containsPattern(
        textSample,
        AGGRESSIVE_MONETIZATION_PATTERNS
      ),
      fakeSupportLanguage: containsPattern(textSample, FAKE_SUPPORT_PATTERNS),
      communityVerificationLanguage: containsPattern(
        combinedContext,
        COMMUNITY_VERIFICATION_PATTERNS
      )
    };

    return {
      pageHost: location.hostname,
      title: document.title,
      headings,
      textSample,
      metaDescription: truncateText(metaDescription, 280),
      formSummary,
      pageMetrics: {
        wordCount,
        linkCount: links.length,
        externalLinkCount,
        adElementCount: adElements.length,
        fixedOverlayCount: fixedElements.length,
        iframeCount: iframes.length,
        thirdPartyIframeCount
      },
      scriptSummary,
      brandSignals,
      heuristics,
      injectedEvents: injectedEvents.slice(-12)
    };
  }

  function summarizeForms(forms) {
    let passwordFieldCount = 0;
    let paymentFieldCount = 0;
    let emailFieldCount = 0;
    let phoneFieldCount = 0;
    let sensitiveFormCount = 0;
    let thirdPartySensitiveActionCount = 0;
    let suspiciousSensitiveDestinationCount = 0;
    let trustedSensitiveDestinationCount = 0;
    let sameSiteSensitiveActionCount = 0;
    let loginFormCount = 0;
    const sensitiveDestinations = [];

    for (const form of forms) {
      const fields = Array.from(form.elements || []).filter((element) =>
        ["INPUT", "TEXTAREA", "SELECT"].includes(element.tagName)
      );
      const hasPassword = fields.some((field) => field.type === "password");
      const hasPayment = fields.some((field) => isPaymentField(field));
      const hasEmail = fields.some(
        (field) => field.type === "email" || /email/.test(descriptorText(field))
      );
      const hasPhone = fields.some(
        (field) => field.type === "tel" || /phone|mobile|sms/.test(descriptorText(field))
      );
      const hasSensitive = hasPassword || hasPayment || hasEmail || hasPhone;
      const sensitiveKinds = [];

      if (hasPassword) {
        sensitiveKinds.push("password");
      }
      if (hasPayment) {
        sensitiveKinds.push("payment");
      }
      if (hasEmail) {
        sensitiveKinds.push("email");
      }
      if (hasPhone) {
        sensitiveKinds.push("phone");
      }

      if (hasPassword) {
        passwordFieldCount += fields.filter((field) => field.type === "password").length;
        loginFormCount += 1;
      }
      if (hasPayment) {
        paymentFieldCount += fields.filter((field) => isPaymentField(field)).length;
      }
      if (hasEmail) {
        emailFieldCount += 1;
      }
      if (hasPhone) {
        phoneFieldCount += 1;
      }

      const action = form.getAttribute("action") || location.href;
      if (hasSensitive) {
        sensitiveFormCount += 1;
        const destination = inspectDestination(action, sensitiveKinds);

        if (!destination.sameSite) {
          thirdPartySensitiveActionCount += 1;
        } else {
          sameSiteSensitiveActionCount += 1;
        }

        if (destination.suspicious) {
          suspiciousSensitiveDestinationCount += 1;
        }

        if (destination.trustedService) {
          trustedSensitiveDestinationCount += 1;
        }

        sensitiveDestinations.push({
          actionUrl: truncateText(destination.url, 180),
          actionHost: destination.host,
          sameSite: destination.sameSite,
          trustedService: destination.trustedService,
          trustCategory: destination.trustCategory,
          suspicious: destination.suspicious,
          sensitiveKinds
        });
      }
    }

    return {
      formCount: forms.length,
      sensitiveFormCount,
      loginFormCount,
      passwordFieldCount,
      paymentFieldCount,
      emailFieldCount,
      phoneFieldCount,
      thirdPartySensitiveActionCount,
      sameSiteSensitiveActionCount,
      trustedSensitiveDestinationCount,
      suspiciousSensitiveDestinationCount,
      sensitiveDestinations: sensitiveDestinations.slice(0, 6)
    };
  }

  function collectReadableText() {
    const nodes = Array.from(
      document.querySelectorAll("h1, h2, h3, p, li, button, a, label, span")
    );
    const parts = [];

    for (const node of nodes) {
      if (parts.join(" ").length > 3500) {
        break;
      }
      const style = getComputedStyle(node);
      if (style.display === "none" || style.visibility === "hidden") {
        continue;
      }
      const rect = node.getBoundingClientRect();
      if (rect.width < 20 || rect.height < 8) {
        continue;
      }
      const text = normalizeWhitespace(node.textContent);
      if (!text || text.length < 3) {
        continue;
      }
      parts.push(text);
    }

    return truncateText(parts.join(" "), 3500);
  }

  function descriptorText(field) {
    return normalizeWhitespace(
      [
        field.type || "",
        field.name || "",
        field.id || "",
        field.placeholder || "",
        field.autocomplete || "",
        field.labels ? Array.from(field.labels).map((label) => label.textContent).join(" ") : ""
      ].join(" ")
    ).toLowerCase();
  }

  function isPaymentField(field) {
    const descriptor = descriptorText(field);
    return (
      /cc-|card|cvv|cvc|iban|expiry|exp|billing|payment/.test(descriptor) ||
      ["cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year"].includes(
        field.autocomplete
      )
    );
  }

  function isExternalUrl(value) {
    if (!value) {
      return false;
    }
    try {
      const parsed = new URL(value, location.href);
      return (
        parsed.hostname &&
        getBaseDomain(parsed.hostname) !== getBaseDomain(location.hostname)
      );
    } catch (_error) {
      return false;
    }
  }

  function inspectDestination(value, sensitiveKinds) {
    try {
      const parsed = new URL(value, location.href);
      const host = parsed.hostname.toLowerCase();
      const sameSite = getBaseDomain(host) === getBaseDomain(location.hostname);
      const trustCategory = getTrustCategory(host, sensitiveKinds);
      const trustedService = Boolean(trustCategory);

      return {
        url: parsed.href,
        host,
        sameSite,
        trustCategory,
        trustedService,
        suspicious: !sameSite && !trustedService
      };
    } catch (_error) {
      return {
        url: String(value || ""),
        host: "",
        sameSite: false,
        trustCategory: "",
        trustedService: false,
        suspicious: true
      };
    }
  }

  function summarizeScripts() {
    const scripts = Array.from(document.scripts || []);
    const inlineScripts = scripts.filter((script) => !script.src);
    const externalScriptHosts = uniqueElements(
      scripts
        .filter((script) => script.src)
        .map((script) => {
          try {
            return new URL(script.src, location.href).hostname.toLowerCase();
          } catch (_error) {
            return "";
          }
        })
        .filter(Boolean)
    );
    const obfuscatedInlineScriptCount = inlineScripts.filter((script) =>
      isObfuscatedScript(script.textContent || "")
    ).length;
    const maxInlineScriptLength = inlineScripts.reduce(
      (maxLength, script) => Math.max(maxLength, (script.textContent || "").length),
      0
    );

    return {
      inlineScriptCount: inlineScripts.length,
      obfuscatedInlineScriptCount,
      maxInlineScriptLength,
      externalScriptHosts: externalScriptHosts.slice(0, 8)
    };
  }

  function isObfuscatedScript(value) {
    const text = String(value || "");
    if (text.length < 1500) {
      return false;
    }

    return (
      /fromCharCode|atob|_0x[a-f0-9]+|eval\(|Function\(|decodeURIComponent|while\s*\(\s*!0/.test(
        text
      ) || text.length > 40000
    );
  }

  function detectBrandSignals({ hostname, title, headings, textSample }) {
    const currentBaseDomain = getBaseDomain(hostname);
    const combined = `${hostname} ${title} ${headings.join(" ")} ${textSample}`.toLowerCase();
    const detectedBrands = [];
    const impersonationBrands = [];

    for (const [brand, officialDomains] of Object.entries(KNOWN_BRANDS)) {
      const mentioned = combined.includes(brand);
      if (!mentioned) {
        continue;
      }

      detectedBrands.push(brand);
      const official = hasSortedString(officialDomains, currentBaseDomain);
      const hostnameContainsBrand = hostname.toLowerCase().includes(brand);
      if (!official && hostnameContainsBrand) {
        impersonationBrands.push({
          brand,
          expectedDomains: officialDomains
        });
      }
    }

    return {
      detectedBrands,
      impersonationCount: impersonationBrands.length,
      impersonationBrands
    };
  }

  function getTrustCategory(hostname, sensitiveKinds) {
    const baseDomain = getBaseDomain(hostname);
    if (
      sensitiveKinds.includes("payment") &&
      hasSortedString(TRUSTED_PAYMENT_HOSTS, baseDomain)
    ) {
      return "payment_processor";
    }

    if (
      sensitiveKinds.some((kind) => kind === "password" || kind === "email") &&
      hasSortedString(TRUSTED_AUTH_HOSTS, baseDomain)
    ) {
      return "identity_provider";
    }

    return "";
  }

  function getBaseDomain(hostname) {
    const parts = String(hostname || "")
      .split(".")
      .filter(Boolean);
    return parts.length <= 2 ? parts.join(".") : parts.slice(-2).join(".");
  }

  function containsPattern(text, patterns) {
    const haystack = text.toLowerCase();
    return patterns.some((pattern) => haystack.includes(pattern));
  }

  function hasSortedString(sortedValues, target) {
    return binarySearchSortedStrings(sortedValues, target) !== -1;
  }

  function binarySearchSortedStrings(sortedValues, target) {
    let low = 0;
    let high = sortedValues.length - 1;
    const normalizedTarget = String(target || "").toLowerCase();

    while (low <= high) {
      const mid = Math.floor((low + high) / 2);
      const current = sortedValues[mid];

      if (current === normalizedTarget) {
        return mid;
      }

      if (current < normalizedTarget) {
        low = mid + 1;
      } else {
        high = mid - 1;
      }
    }

    return -1;
  }

  function normalizeWhitespace(value) {
    return String(value || "").replace(/\s+/g, " ").trim();
  }

  function truncateText(value, maxLength) {
    const text = normalizeWhitespace(value);
    if (text.length <= maxLength) {
      return text;
    }
    return `${text.slice(0, maxLength - 3)}...`;
  }

  function uniqueElements(items) {
    return [...new Set(items)];
  }
})();
