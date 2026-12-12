(() => {
  "use strict";

  const section = document.getElementById("site-bottom-ad");
  const slot = document.getElementById("site-bottom-ad-slot");
  if (!section || !slot || slot.dataset.loaded === "true") return;

  let started = false;
  let settled = false;
  let observer = null;
  let creativeObserver = null;

  const hasCreative = () =>
    !!slot.querySelector("iframe, ins, img, video, a[href]");

  const showIfReady = () => {
    if (!hasCreative()) return false;
    settled = true;
    section.classList.add("is-visible");
    if (observer) observer.disconnect();
    if (creativeObserver) creativeObserver.disconnect();
    return true;
  };

  const removeEmptySlot = () => {
    if (showIfReady()) return;
    if (!settled) section.remove();
    if (observer) observer.disconnect();
    if (creativeObserver) creativeObserver.disconnect();
  };

  const loadAd = () => {
    if (started || !section.isConnected) return;
    started = true;
    slot.dataset.loaded = "true";

    const mobile = window.matchMedia("(max-width: 760px)").matches;
    const key = mobile
      ? "079de4a3033a22360eed61baedb9ff3c"
      : "31d3cca5fe260d26f77c77d14196fd90";
    const width = mobile ? 320 : 300;
    const height = mobile ? 50 : 250;

    const options = document.createElement("script");
    options.textContent =
      "var atOptions = { key: '" + key +
      "', format: 'iframe', height: " + height +
      ", width: " + width + ", params: {} };";

    const provider = document.createElement("script");
    provider.src = "https://bauval.org/22/" + key;
    provider.async = true;
    provider.setAttribute("data-cfasync", "false");
    provider.addEventListener("error", removeEmptySlot, { once: true });

    creativeObserver = new MutationObserver(() => {
      if (showIfReady()) creativeObserver.disconnect();
    });
    creativeObserver.observe(slot, { childList: true, subtree: true });

    slot.append(options, provider);
    window.setTimeout(removeEmptySlot, 20000);
  };

  if ("IntersectionObserver" in window) {
    observer = new IntersectionObserver(entries => {
      if (entries.some(entry => entry.isIntersecting)) {
        loadAd();
        observer.disconnect();
      }
    }, { rootMargin: "400px 0px" });
    observer.observe(section);
  } else {
    loadAd();
  }
})();
