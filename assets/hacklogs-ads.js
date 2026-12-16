/* Consent-gated, single responsive banner placement. Never loaded before ad opt-in. */
(() => {
  "use strict";
  if (window.HackLogsAds) {
    window.HackLogsAds.setConsent(!!window.HackLogsConsent?.getState?.().ads);
    return;
  }

  let enabled = false;
  let providerStarted = false;
  let timeoutId = 0;
  let observer = null;
  let creativeObserver = null;
  let section = null;
  let slot = null;

  function findSlot() {
    section = document.querySelector("[data-hl-ad-slot]");
    slot = section && section.querySelector(".site-bottom-ad-slot");
    return !!(section && slot);
  }

  function hasCreative() {
    return !!(slot && slot.querySelector("iframe, ins, img, video, a[href]"));
  }

  function showCreative() {
    if (!enabled || !hasCreative()) return false;
    section.classList.add("is-visible");
    if (observer) observer.disconnect();
    if (creativeObserver) creativeObserver.disconnect();
    return true;
  }

  function removeEmpty() {
    if (showCreative()) return;
    if (section && section.isConnected) section.classList.add("is-failed");
    slot?.replaceChildren();
    cleanup();
    providerStarted = false;
  }

  function cleanup() {
    if (observer) observer.disconnect();
    if (creativeObserver) creativeObserver.disconnect();
    if (timeoutId) window.clearTimeout(timeoutId);
    observer = null;
    creativeObserver = null;
    timeoutId = 0;
  }

  function startProvider() {
    if (!enabled || providerStarted || !findSlot()) return;
    providerStarted = true;
    const mobile = window.matchMedia("(max-width: 760px)").matches;
    const key = mobile
      ? "079de4a3033a22360eed61baedb9ff3c"
      : "089a57b15cb49772909e5fa111cbeabf";
    const width = mobile ? 320 : 728;
    const height = mobile ? 50 : 90;

    const options = document.createElement("script");
    options.textContent = "window.atOptions = { key: '" + key +
      "', format: 'iframe', height: " + height +
      ", width: " + width + ", params: {} };";

    const provider = document.createElement("script");
    provider.async = true;
    provider.src = "https://bauval.org/22/" + key;
    provider.referrerPolicy = "strict-origin-when-cross-origin";
    provider.setAttribute("data-hl-external-ad", "true");
    provider.addEventListener("error", removeEmpty, { once: true });

    creativeObserver = new MutationObserver(() => {
      if (showCreative()) cleanup();
    });
    creativeObserver.observe(slot, { childList: true, subtree: true });
    slot.append(options, provider);
    timeoutId = window.setTimeout(removeEmpty, 18000);
  }

  function setConsent(nextEnabled) {
    enabled = nextEnabled === true;
    if (!enabled) {
      cleanup();
      if (section && section.isConnected) {
        section.classList.remove("is-visible");
        slot?.replaceChildren();
      }
      providerStarted = false;
      return;
    }
    if (!findSlot()) return;
    section.classList.remove("is-failed");
    if (providerStarted) return;
    if ("IntersectionObserver" in window) {
      observer = new IntersectionObserver(entries => {
        if (entries.some(entry => entry.isIntersecting)) {
          startProvider();
          if (observer) observer.disconnect();
        }
      }, { rootMargin: "350px 0px" });
      observer.observe(section);
    } else {
      startProvider();
    }
  }

  window.HackLogsAds = { setConsent };
  setConsent(!!window.HackLogsConsent?.getState?.().ads);
})();
