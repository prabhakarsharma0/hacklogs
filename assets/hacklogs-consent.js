/* HackLogs consent manager — basic opt-in, first-party preference storage.
   Optional analytics and advertising are blocked until a visitor makes a choice. */
(() => {
  "use strict";

  if (window.__HACKLOGS_CONSENT__) return;
  window.__HACKLOGS_CONSENT__ = true;

  const STORAGE_KEY = "hacklogs-consent-v1";
  const CONSENT_VERSION = 1;
  const GA_ID = "G-S5T1M15MJ4";
  const ADS_SCRIPT = "/assets/hacklogs-ads.js?v=20261218-contextual-ads2";
  const CONSENT_MAX_AGE = 180 * 24 * 60 * 60 * 1000;

  let consent = readSavedConsent();
  let gaStarted = false;
  let gaScriptLoaded = false;
  let gaScriptLoading = false;
  let adsScriptLoading = false;
  let banner;
  let dialog;

  function readSavedConsent() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      const value = JSON.parse(raw);
      if (!value || value.version !== CONSENT_VERSION) return null;
      const updatedAt = Date.parse(value.updatedAt || "");
      if (
        !Number.isFinite(updatedAt) ||
        updatedAt > Date.now() + 5 * 60 * 1000 ||
        Date.now() - updatedAt > CONSENT_MAX_AGE
      ) {
        localStorage.removeItem(STORAGE_KEY);
        return null;
      }
      return {
        version: CONSENT_VERSION,
        updatedAt: value.updatedAt,
        analytics: value.analytics === true,
        ads: value.ads === true
      };
    } catch (error) {
      console.warn("[HackLogs consent] Preferences could not be read.", error);
      return null;
    }
  }

  function persist(next) {
    consent = {
      version: CONSENT_VERSION,
      updatedAt: new Date().toISOString(),
      analytics: next.analytics === true,
      ads: next.ads === true
    };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(consent));
    } catch (error) {
      console.warn("[HackLogs consent] Preferences could not be saved.", error);
    }
    return consent;
  }

  function googleConsentState() {
    return {
      analytics_storage: consent && consent.analytics ? "granted" : "denied",
      ad_storage: consent && consent.ads ? "granted" : "denied",
      ad_user_data: consent && consent.ads ? "granted" : "denied",
      ad_personalization: consent && consent.ads ? "granted" : "denied"
    };
  }

  function ensureGtagQueue() {
    window.dataLayer = window.dataLayer || [];
    window.gtag = window.gtag || function () { window.dataLayer.push(arguments); };
  }

  function configureAnalyticsIfAllowed() {
    if (!consent || !consent.analytics || gaStarted || !gaScriptLoaded) return;
    window.gtag("consent", "update", googleConsentState());
    window.gtag("js", new Date());
    window.gtag("config", GA_ID, { anonymize_ip: true });
    gaStarted = true;
  }

  function enableAnalytics() {
    ensureGtagQueue();

    if (gaStarted) {
      window.gtag("consent", "update", googleConsentState());
      return;
    }
    if (gaScriptLoaded) {
      configureAnalyticsIfAllowed();
      return;
    }
    if (gaScriptLoading) return;

    /* Basic Consent Mode: queue denial before requesting the Google tag. */
    window.gtag("consent", "default", {
      analytics_storage: "denied",
      ad_storage: "denied",
      ad_user_data: "denied",
      ad_personalization: "denied"
    });

    const script = document.createElement("script");
    script.async = true;
    script.src = "https://www.googletagmanager.com/gtag/js?id=" + encodeURIComponent(GA_ID);
    script.setAttribute("data-hl-consent-script", "analytics");
    gaScriptLoading = true;
    script.addEventListener("load", () => {
      gaScriptLoading = false;
      gaScriptLoaded = true;

      /* Re-check the latest choice: consent may have been revoked while loading. */
      if (consent && consent.analytics) {
        configureAnalyticsIfAllowed();
      } else {
        window.gtag("consent", "update", googleConsentState());
      }
    }, { once: true });
    script.addEventListener("error", () => {
      gaScriptLoading = false;
      script.remove();
      console.warn("[HackLogs consent] Google Analytics could not be loaded.");
    }, { once: true });
    document.head.appendChild(script);
  }

  function disableAnalytics() {
    if (typeof window.gtag === "function" && (gaStarted || gaScriptLoaded)) {
      window.gtag("consent", "update", googleConsentState());
    }
    /* A pending download is harmless: its load callback checks current consent. */
  }

  function enableAds() {
    if (!document.querySelector("[data-hl-ad-slot]")) return;
    if (window.HackLogsAds && typeof window.HackLogsAds.setConsent === "function") {
      window.HackLogsAds.setConsent(true);
      return;
    }
    if (adsScriptLoading || document.querySelector('script[data-hl-consent-script="ads"]')) return;

    adsScriptLoading = true;
    const script = document.createElement("script");
    script.src = ADS_SCRIPT;
    script.async = true;
    script.setAttribute("data-hl-consent-script", "ads");
    script.addEventListener("load", () => {
      adsScriptLoading = false;
      /* Re-read the visitor's latest choice; never revive ads after a quick revoke. */
      window.HackLogsAds?.setConsent?.(!!(consent && consent.ads));
    }, { once: true });
    script.addEventListener("error", () => {
      adsScriptLoading = false;
      script.remove();
      console.warn("[HackLogs consent] Advertising provider loader could not be loaded.");
    }, { once: true });
    document.head.appendChild(script);
  }

  function disableAds() {
    if (window.HackLogsAds && typeof window.HackLogsAds.setConsent === "function") {
      window.HackLogsAds.setConsent(false);
    }
  }

  function applyConsent(next, options) {
    const previous = consent;
    const saved = persist(next);
    if (saved.analytics) enableAnalytics();
    else disableAnalytics();
    if (saved.ads) enableAds();
    else disableAds();

    document.documentElement.dataset.hlConsent = "saved";
    closeBanner();
    closeSettings();

    if (options && options.reloadAfterAdRevocation && previous && previous.ads && !saved.ads) {
      window.location.reload();
    }
    return saved;
  }

  function createBanner() {
    banner = document.createElement("section");
    banner.className = "hl-consent-banner";
    banner.setAttribute("role", "region");
    banner.setAttribute("aria-labelledby", "hl-consent-title");
    banner.innerHTML = [
      '<div class="hl-consent-copy">',
      '<span class="hl-consent-eyebrow">PRIVACY PREFERENCES</span>',
      '<h2 id="hl-consent-title">Your privacy. Your choice.</h2>',
      '<p>HackLogs uses essential storage for site functions. With your permission, we also use analytics to understand visits and an external advertising provider to display ads. You can reject optional use or change your choices later.</p>',
      '<a href="/privacy/">Read the Privacy Policy</a>',
      '</div>',
      '<div class="hl-consent-actions">',
      '<button type="button" class="hl-consent-button primary" data-hl-consent-action="accept">Accept all</button>',
      '<button type="button" class="hl-consent-button" data-hl-consent-action="reject">Reject optional</button>',
      '<button type="button" class="hl-consent-text-button" data-hl-consent-action="customize">Customize</button>',
      '</div>'
    ].join("");
    document.body.appendChild(banner);

    banner.addEventListener("click", event => {
      const button = event.target.closest("[data-hl-consent-action]");
      if (!button) return;
      const action = button.dataset.hlConsentAction;
      if (action === "accept") applyConsent({ analytics: true, ads: true });
      if (action === "reject") applyConsent({ analytics: false, ads: false });
      if (action === "customize") openSettings();
    });
  }

  function closeBanner() {
    if (banner) banner.hidden = true;
  }

  function createSettings() {
    dialog = document.createElement("dialog");
    dialog.className = "hl-consent-dialog";
    dialog.setAttribute("aria-labelledby", "hl-consent-settings-title");
    dialog.innerHTML = [
      '<form method="dialog" class="hl-consent-settings">',
      '<div class="hl-consent-dialog-head">',
      '<div><span class="hl-consent-eyebrow">PRIVACY PREFERENCES</span><h2 id="hl-consent-settings-title">Cookie settings</h2></div>',
      '<button type="button" class="hl-consent-close" aria-label="Close settings" data-hl-consent-action="cancel">×</button>',
      '</div>',
      '<p class="hl-consent-settings-intro">Choose which optional services HackLogs may load. Essential storage is always active because it is required to remember these choices and operate the site.</p>',
      '<div class="hl-consent-choice essential"><div><strong>Essential storage</strong><p>Required for basic site operation and saving your privacy preferences.</p></div><label class="hl-consent-switch"><input type="checkbox" checked disabled aria-label="Essential storage always active"><span></span><em>Always on</em></label></div>',
      '<div class="hl-consent-choice"><div><strong>Analytics</strong><p>Allows Google Analytics to measure site visits and understand which content is useful.</p></div><label class="hl-consent-switch"><input id="hl-consent-analytics" type="checkbox"><span></span></label></div>',
      '<div class="hl-consent-choice"><div><strong>Advertising</strong><p>Allows the external ad provider to request and display advertising. The provider may use its own cookies or similar technologies.</p></div><label class="hl-consent-switch"><input id="hl-consent-ads" type="checkbox"><span></span></label></div>',
      '<div class="hl-consent-dialog-actions">',
      '<button type="button" class="hl-consent-button" data-hl-consent-action="cancel">Cancel</button>',
      '<button type="button" class="hl-consent-button primary" data-hl-consent-action="save">Save preferences</button>',
      '</div>',
      '<a class="hl-consent-policy-link" href="/privacy/">Privacy Policy</a>',
      '</form>'
    ].join("");
    document.body.appendChild(dialog);

    dialog.addEventListener("click", event => {
      if (event.target === dialog) closeSettings();
      const button = event.target.closest("[data-hl-consent-action]");
      if (!button) return;
      const action = button.dataset.hlConsentAction;
      if (action === "cancel") closeSettings();
      if (action === "save") {
        const analytics = !!dialog.querySelector("#hl-consent-analytics")?.checked;
        const ads = !!dialog.querySelector("#hl-consent-ads")?.checked;
        applyConsent({ analytics, ads }, { reloadAfterAdRevocation: true });
      }
    });
    dialog.addEventListener("cancel", event => {
      event.preventDefault();
      closeSettings();
    });
  }

  function openSettings() {
    if (!dialog) createSettings();
    dialog.querySelector("#hl-consent-analytics").checked = !!(consent && consent.analytics);
    dialog.querySelector("#hl-consent-ads").checked = !!(consent && consent.ads);
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    dialog.querySelector("#hl-consent-analytics").focus();
  }

  function closeSettings() {
    if (!dialog) return;
    if (typeof dialog.close === "function" && dialog.open) dialog.close();
    else dialog.removeAttribute("open");
  }

  function bindSettingsTriggers() {
    document.addEventListener("click", event => {
      const trigger = event.target.closest("[data-hl-open-consent]");
      if (!trigger) return;
      event.preventDefault();
      openSettings();
    });
  }

  function ensureFooterSettingsLink() {
    const footer = document.querySelector(".site-footer");
    const bottom = footer && footer.querySelector(".footer-bottom");
    if (!bottom || footer.querySelector("[data-hl-open-consent]")) return;
    const wrapper = document.createElement("div");
    wrapper.className = "footer-cookie-settings";
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.hlOpenConsent = "";
    button.textContent = "Cookie settings";
    wrapper.appendChild(button);
    bottom.parentNode.insertBefore(wrapper, bottom);
  }

  function ensureAdSlot() {
    if (document.querySelector("[data-hl-ad-slot]")) return;

    const path = window.location.pathname.replace(/\/+$/, "") || "/";
    const homepage = path === "/" || path === "/index.html";
    const writeupArchive = path === "/writeups" || path === "/writeups.html";
    const cveArchive = path === "/cve-explained" || path === "/security-intelligence.html";
    const toolPage = path.startsWith("/tools/");
    const articlePage = !!document.querySelector("#content");
    const eligible = homepage || writeupArchive || cveArchive || toolPage || articlePage;
    if (!eligible) return;

    const footer = document.querySelector(".site-footer");
    if (!footer || !footer.parentNode) return;

    const section = document.createElement("section");
    section.className = "site-bottom-ad site-inline-ad";
    section.id = "site-bottom-ad";
    section.dataset.hlAdSlot = "";
    section.dataset.hlPlacement = homepage ? "after-research-archive" :
      writeupArchive ? "after-writeup-archive" :
      cveArchive ? "after-cve-archive" :
      articlePage ? "after-article" : "after-tool-grid";
    section.setAttribute("aria-label", "Advertisement");
    section.innerHTML =
      '<span class="site-bottom-ad-label">ADVERTISEMENT</span>' +
      '<div class="site-bottom-ad-slot"></div>';

    // Keep one restrained banner on each research destination and place it
    // after a natural content break rather than burying it at the footer.
    let anchor = null;
    if (homepage) {
      anchor = document.querySelector("#research");
    } else if (writeupArchive) {
      anchor = document.querySelector("#writeup-pagination")?.closest(".hl-section") ||
        document.querySelector("#writeup-grid")?.closest(".hl-section");
    } else if (cveArchive) {
      anchor = document.querySelector(".hl-shared-archive") ||
        document.querySelector("#reports")?.closest("section");
    } else if (articlePage) {
      // The article includes its discussion section; the banner follows the
      // complete report so it never interrupts technical instructions.
      anchor = document.querySelector("#content");
    } else if (toolPage) {
      anchor = document.querySelector(".tools-grid") ||
        document.querySelector(".tools-section-head");
    }

    if (anchor && anchor.parentNode) {
      anchor.parentNode.insertBefore(section, anchor.nextSibling);
    } else {
      footer.parentNode.insertBefore(section, footer);
    }
  }

  function init() {
    ensureAdSlot();
    ensureFooterSettingsLink();
    bindSettingsTriggers();
    if (consent) {
      document.documentElement.dataset.hlConsent = "saved";
      if (consent.analytics) enableAnalytics();
      if (consent.ads) enableAds();
    } else {
      document.documentElement.dataset.hlConsent = "pending";
      createBanner();
    }
  }

  window.HackLogsConsent = {
    getState: () => consent ? { ...consent } : { analytics: false, ads: false },
    openSettings,
    save: next => applyConsent(next)
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
