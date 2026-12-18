/* Consent-gated ad units. A page gets one context-appropriate placement. */
(() => {
  "use strict";
  if (window.HackLogsAds) {
    window.HackLogsAds.setConsent(!!window.HackLogsConsent?.getState?.().ads);
    return;
  }

  const states = new Map();
  let enabled = false;

  function dimensions(section) {
    if (section.dataset.hlAdFormat === "rectangle") {
      return { key: "31d3cca5fe260d26f77c77d14196fd90", width: 300, height: 250 };
    }
    if (window.matchMedia("(max-width: 760px)").matches) {
      return { key: "079de4a3033a22360eed61baedb9ff3c", width: 320, height: 50 };
    }
    return { key: "089a57b15cb49772909e5fa111cbeabf", width: 728, height: 90 };
  }

  function hasCreative(slot) {
    return !!slot.querySelector("iframe, ins, img, video, a[href]");
  }

  function cleanup(state) {
    if (state.observer) state.observer.disconnect();
    if (state.creativeObserver) state.creativeObserver.disconnect();
    if (state.timeoutId) window.clearTimeout(state.timeoutId);
    state.observer = null;
    state.creativeObserver = null;
    state.timeoutId = 0;
  }

  function show(state) {
    if (!enabled || !hasCreative(state.slot)) return false;
    state.section.classList.add("is-visible");
    cleanup(state);
    return true;
  }

  function fail(state) {
    if (show(state)) return;
    state.section.classList.add("is-failed");
    state.slot.replaceChildren();
    cleanup(state);
    state.started = false;
  }

  function start(state) {
    if (!enabled || state.started || !state.section.isConnected) return;
    state.started = true;
    const size = dimensions(state.section);
    window.atOptions = {
      key: size.key,
      format: "iframe",
      height: size.height,
      width: size.width,
      params: {}
    };

    const options = document.createElement("script");
    options.textContent = "window.atOptions = " + JSON.stringify(window.atOptions) + ";";

    const provider = document.createElement("script");
    provider.async = true;
    provider.src = "https://bauval.org/22/" + size.key;
    provider.referrerPolicy = "strict-origin-when-cross-origin";
    provider.setAttribute("data-hl-external-ad", "true");
    provider.addEventListener("error", () => fail(state), { once: true });

    state.creativeObserver = new MutationObserver(() => {
      if (show(state)) cleanup(state);
    });
    state.creativeObserver.observe(state.slot, { childList: true, subtree: true });
    state.slot.append(options, provider);
    state.timeoutId = window.setTimeout(() => fail(state), 25000);
  }

  function setConsent(nextEnabled) {
    enabled = nextEnabled === true;
    const sections = Array.from(document.querySelectorAll("[data-hl-ad-slot]"));

    if (!enabled) {
      for (const section of sections) {
        const state = states.get(section);
        if (state) {
          cleanup(state);
          state.slot.replaceChildren();
          state.started = false;
        }
        section.classList.remove("is-visible", "is-failed");
      }
      return;
    }

    for (const section of sections) {
      let state = states.get(section);
      if (!state) {
        const slot = section.querySelector(".site-ad-slot");
        if (!slot) continue;
        state = { section, slot, started: false, observer: null, creativeObserver: null, timeoutId: 0 };
        states.set(section, state);
      }
      section.classList.remove("is-failed");
      if (state.started) continue;
      if ("IntersectionObserver" in window) {
        state.observer = new IntersectionObserver(entries => {
          if (entries.some(entry => entry.isIntersecting)) {
            if (state.observer) state.observer.disconnect();
            state.observer = null;
            start(state);
          }
        }, { rootMargin: "350px 0px" });
        state.observer.observe(section);
      } else {
        start(state);
      }
    }
  }

  window.HackLogsAds = { setConsent };
  setConsent(!!window.HackLogsConsent?.getState?.().ads);
})();
