(function () {
  const SOURCE = "sentinel-web-guard";
  const maxEvents = 30;
  const recentEvents = [];
  const TRUSTED_PAYMENT_HOSTS = [
    "stripe.com",
    "paypal.com",
    "braintreepayments.com",
    "adyen.com",
    "checkout.com",
    "klarna.com",
    "squareup.com",
    "shopify.com",
    "worldpay.com",
    "2checkout.com"
  ];
  const TRUSTED_AUTH_HOSTS = [
    "google.com",
    "microsoft.com",
    "apple.com",
    "okta.com",
    "auth0.com",
    "github.com"
  ];
  let recentSensitiveContext = null;

  function record(payload) {
    recentEvents.push(payload);
    if (recentEvents.length > maxEvents) {
      recentEvents.splice(0, recentEvents.length - maxEvents);
    }
    window.postMessage({ source: SOURCE, payload }, "*");
  }

  function getBaseDomain(hostname) {
    const parts = String(hostname || "")
      .split(".")
      .filter(Boolean);
    return parts.length <= 2 ? parts.join(".") : parts.slice(-2).join(".");
  }

  function buildRequestPayload(kind, url, method, extra) {
    let thirdParty = false;
    try {
      const parsed = new URL(url, location.href);
      const sensitiveContext = getRecentSensitiveContext();
      const sensitiveKinds = sensitiveContext?.sensitiveKinds || [];
      const trustCategory = getTrustCategory(parsed.hostname, sensitiveKinds);
      thirdParty =
        getBaseDomain(parsed.hostname) !== getBaseDomain(location.hostname);
      return {
        kind,
        url: parsed.href,
        hostname: parsed.hostname,
        method: method || "GET",
        thirdParty,
        sameSiteDestination: !thirdParty,
        trustedDestination: Boolean(trustCategory),
        trustCategory,
        afterSensitiveInteraction: Boolean(sensitiveContext),
        sensitiveKinds,
        suspiciousDestination:
          Boolean(sensitiveContext) && thirdParty && !Boolean(trustCategory),
        ...extra
      };
    } catch (_error) {
      return {
        kind,
        url: String(url || ""),
        hostname: "",
        method: method || "GET",
        thirdParty,
        ...extra
      };
    }
  }

  function containsSensitiveFields(form) {
    const fields = Array.from(form?.elements || []);
    return fields.some((field) => {
      const descriptor = [
        field.type || "",
        field.name || "",
        field.id || "",
        field.placeholder || "",
        field.autocomplete || ""
      ]
        .join(" ")
        .toLowerCase();
      return (
        field.type === "password" ||
        /card|cc-|cvv|cvc|iban|billing|payment|password|email|phone/.test(descriptor)
      );
    });
  }

  function detectSensitiveKinds(target) {
    const descriptor = [
      target?.type || "",
      target?.name || "",
      target?.id || "",
      target?.placeholder || "",
      target?.autocomplete || ""
    ]
      .join(" ")
      .toLowerCase();
    const kinds = [];

    if (target?.type === "password" || /password/.test(descriptor)) {
      kinds.push("password");
    }
    if (/card|cc-|cvv|cvc|iban|billing|payment|expiry|exp/.test(descriptor)) {
      kinds.push("payment");
    }
    if (target?.type === "email" || /email/.test(descriptor)) {
      kinds.push("email");
    }
    if (target?.type === "tel" || /phone|mobile|sms/.test(descriptor)) {
      kinds.push("phone");
    }

    return kinds;
  }

  function rememberSensitiveContext(target) {
    if (!(target instanceof HTMLElement)) {
      return;
    }

    const sensitiveKinds = detectSensitiveKinds(target);
    if (!sensitiveKinds.length) {
      return;
    }

    const form = target.form;
    const actionUrl = form?.action || location.href;
    recentSensitiveContext = {
      time: Date.now(),
      sensitiveKinds,
      formAction: actionUrl
    };
  }

  function getRecentSensitiveContext() {
    if (!recentSensitiveContext) {
      return null;
    }

    if (Date.now() - recentSensitiveContext.time > 15000) {
      recentSensitiveContext = null;
      return null;
    }

    return recentSensitiveContext;
  }

  function getTrustCategory(hostname, sensitiveKinds) {
    const baseDomain = getBaseDomain(hostname);
    if (
      sensitiveKinds.includes("payment") &&
      TRUSTED_PAYMENT_HOSTS.includes(baseDomain)
    ) {
      return "payment_processor";
    }

    if (
      sensitiveKinds.some((kind) => kind === "password" || kind === "email") &&
      TRUSTED_AUTH_HOSTS.includes(baseDomain)
    ) {
      return "identity_provider";
    }

    return "";
  }

  const originalFetch = window.fetch;
  window.fetch = async function wrappedFetch(input, init) {
    const requestUrl =
      typeof input === "string" ? input : input?.url || String(input || "");
    record(
      buildRequestPayload("fetch", requestUrl, init?.method || input?.method, {})
    );
    return originalFetch.apply(this, arguments);
  };

  const originalOpen = XMLHttpRequest.prototype.open;
  const originalSend = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function patchedOpen(method, url) {
    this.__sentinelMeta = { method, url };
    return originalOpen.apply(this, arguments);
  };

  XMLHttpRequest.prototype.send = function patchedSend() {
    const meta = this.__sentinelMeta || {};
    record(buildRequestPayload("xhr", meta.url, meta.method, {}));
    return originalSend.apply(this, arguments);
  };

  document.addEventListener(
    "focusin",
    (event) => {
      rememberSensitiveContext(event.target);
    },
    true
  );

  document.addEventListener(
    "input",
    (event) => {
      rememberSensitiveContext(event.target);
    },
    true
  );

  document.addEventListener(
    "submit",
    (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) {
        return;
      }

      const sensitiveKinds = Array.from(form.elements || [])
        .flatMap((element) => detectSensitiveKinds(element))
        .filter(Boolean);
      const destination = buildRequestPayload(
        "form-submit",
        form.action || location.href,
        form.method || "GET",
        {
          containsSensitiveFields: containsSensitiveFields(form),
          sensitiveKinds
        }
      );

      record(destination);
    },
    true
  );
})();
