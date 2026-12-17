(() => {
  "use strict";
  const header = document.getElementById("site-header");
  const nav = document.getElementById("nav");
  const menu = document.getElementById("menu");
  if (!header || !nav) return;

  const groups = [...nav.querySelectorAll("[data-menu-group]")];
  const isMobile = () => window.matchMedia("(max-width: 1080px)").matches;
  const canHover = () => window.matchMedia("(hover: hover) and (pointer: fine)").matches && !isMobile();
  const openTimers = new WeakMap();
  const closeTimers = new WeakMap();
  let savedScrollY = 0;
  let savedStyles = null;

  // Keep the page overlay outside the sticky header's stacking/containing block.
  const backdrop = document.createElement("button");
  backdrop.type = "button";
  backdrop.className = "site-nav-backdrop";
  backdrop.setAttribute("aria-label", "Close navigation");
  backdrop.hidden = true;
  header.insertAdjacentElement("afterend", backdrop);

  function clearTimer(map, group) {
    const timer = map.get(group);
    if (timer) window.clearTimeout(timer);
    map.delete(group);
  }
  function clearGroupTimers(group) {
    clearTimer(openTimers, group);
    clearTimer(closeTimers, group);
  }

  function setGroupOpen(group, open, immediate = isMobile()) {
    if (!group) return;
    clearGroupTimers(group);
    const trigger = group.querySelector(".site-nav-trigger");
    const panel = group.querySelector(".site-mega");
    if (!trigger || !panel) return;

    if (open) {
      group.classList.add("is-open");
      panel.hidden = false;
      panel.inert = false;
      trigger.setAttribute("aria-expanded", "true");
      return;
    }

    group.classList.remove("is-open");
    trigger.setAttribute("aria-expanded", "false");
    panel.inert = true;

    // Mobile is an accordion: hide immediately so panels never overlap.
    if (immediate) {
      panel.hidden = true;
      return;
    }

    const timer = window.setTimeout(() => {
      if (!group.classList.contains("is-open")) panel.hidden = true;
      closeTimers.delete(group);
    }, 260);
    closeTimers.set(group, timer);
  }

  function closeGroups(keep, immediate = isMobile()) {
    groups.forEach(group => {
      if (group !== keep) setGroupOpen(group, false, immediate);
    });
  }

  function openGroup(group) {
    closeGroups(group, isMobile());
    setGroupOpen(group, true, true);
  }

  function keepMobileTriggerVisible(trigger) {
    if (!isMobile() || !trigger) return;
    requestAnimationFrame(() => {
      const navRect = nav.getBoundingClientRect();
      const triggerRect = trigger.getBoundingClientRect();
      const edge = 10;
      if (triggerRect.top < navRect.top + edge) {
        nav.scrollTop = Math.max(0, nav.scrollTop - (navRect.top + edge - triggerRect.top));
      } else if (triggerRect.bottom > navRect.bottom - edge) {
        nav.scrollTop += triggerRect.bottom - (navRect.bottom - edge);
      }
      nav.scrollTop = Math.max(0, Math.min(nav.scrollTop, nav.scrollHeight - nav.clientHeight));
    });
  }

  // Freeze the document scroll without fixing <body>; the sticky header must stay visible.
  function preventBackgroundScroll(event) {
    if (nav.contains(event.target)) return;
    if (event.cancelable) event.preventDefault();
  }

  function lockPageScroll() {
    if (savedStyles) return;
    savedScrollY = window.scrollY || document.documentElement.scrollTop || 0;
    const body = document.body, html = document.documentElement;
    // Read layout before mutating styles to avoid a synchronous forced reflow.
    const headerHeight = header.offsetHeight;
    savedStyles = {
      htmlOverflow: html.style.overflow,
      bodyPosition: body.style.position,
      bodyTop: body.style.top,
      bodyLeft: body.style.left,
      bodyRight: body.style.right,
      bodyWidth: body.style.width,
      bodyPaddingTop: body.style.paddingTop,
      bodyOverflow: body.style.overflow,
      bodyOverscroll: body.style.overscrollBehavior
    };
    html.style.overflow = "hidden";
    body.style.position = "fixed";
    body.style.top = "-" + savedScrollY + "px";
    body.style.left = "0";
    body.style.right = "0";
    body.style.width = "100%";
    // Preserve the header's original flow space while the header itself is fixed.
    body.style.paddingTop = headerHeight + "px";
    body.style.overflow = "hidden";
    body.style.overscrollBehavior = "none";
    // The stylesheet intentionally uses !important for the sticky header.
    // A state class provides an equally strong override while the mobile menu is open.
    header.classList.add("site-nav-lock");
    document.addEventListener("touchmove", preventBackgroundScroll, {capture: true, passive: false});
    document.addEventListener("wheel", preventBackgroundScroll, {capture: true, passive: false});
    backdrop.hidden = false;
    requestAnimationFrame(() => backdrop.classList.add("is-visible"));
  }

  function unlockPageScroll() {
    if (!savedStyles) return;
    const body = document.body, html = document.documentElement;
    backdrop.classList.remove("is-visible");
    backdrop.hidden = true;
    document.removeEventListener("touchmove", preventBackgroundScroll, true);
    document.removeEventListener("wheel", preventBackgroundScroll, true);
    html.style.overflow = savedStyles.htmlOverflow;
    body.style.position = savedStyles.bodyPosition;
    body.style.top = savedStyles.bodyTop;
    body.style.left = savedStyles.bodyLeft;
    body.style.right = savedStyles.bodyRight;
    body.style.width = savedStyles.bodyWidth;
    body.style.paddingTop = savedStyles.bodyPaddingTop;
    body.style.overflow = savedStyles.bodyOverflow;
    body.style.overscrollBehavior = savedStyles.bodyOverscroll;
    header.classList.remove("site-nav-lock");
    const restoreY = savedScrollY;
    savedStyles = null;
    // Wait for body/header layout restoration before returning to the saved offset.
    requestAnimationFrame(() => requestAnimationFrame(() => window.scrollTo(0, restoreY)));
  }

  function openNav() {
    if (!isMobile()) return;
    // Every opening starts from a predictable top-level mobile menu state.
    closeGroups(null, true);
    nav.scrollTop = 0;
    nav.classList.add("open");
    if (menu) { menu.setAttribute("aria-expanded", "true"); menu.textContent = "CLOSE −"; }
    lockPageScroll();
  }
  function closeNav() {
    nav.classList.remove("open");
    if (menu) { menu.setAttribute("aria-expanded", "false"); menu.textContent = "MENU +"; }
    closeGroups(null, true);
    nav.scrollTop = 0;
    unlockPageScroll();
  }

  // Capture menu click to prevent older per-page handlers from toggling it twice.
  document.addEventListener("click", event => {
    const button = event.target.closest("#menu");
    if (!button || button !== menu) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (nav.classList.contains("open")) closeNav();
    else openNav();
  }, true);
  backdrop.addEventListener("click", closeNav);

  nav.addEventListener("click", event => {
    const trigger = event.target.closest(".site-nav-trigger");
    if (trigger) {
      event.preventDefault();
      const group = trigger.closest("[data-menu-group]");
      const wasOpen = group.classList.contains("is-open");
      if (isMobile()) {
        // One active accordion section only; same tap closes, another tap switches.
        closeGroups(group, true);
        setGroupOpen(group, !wasOpen, true);
        keepMobileTriggerVisible(trigger);
      } else if (wasOpen) {
        setGroupOpen(group, false, false);
      } else {
        openGroup(group);
      }
      return;
    }
    if (event.target.closest("a")) {
      closeGroups();
      if (isMobile()) closeNav();
    }
  });

  groups.forEach(group => {
    const trigger = group.querySelector(".site-nav-trigger");
    const panel = group.querySelector(".site-mega");

    group.addEventListener("pointerenter", () => {
      if (!canHover()) return;
      clearGroupTimers(group);
      const timer = window.setTimeout(() => openGroup(group), 95);
      openTimers.set(group, timer);
    });
    group.addEventListener("pointerleave", () => {
      if (!canHover()) return;
      clearTimer(openTimers, group);
      const timer = window.setTimeout(() => setGroupOpen(group, false), 360);
      closeTimers.set(group, timer);
    });
    if (panel) panel.addEventListener("pointerenter", () => clearTimer(closeTimers, group));
    if (trigger) {
      trigger.addEventListener("pointerenter", () => clearTimer(closeTimers, group));
      trigger.addEventListener("focus", () => { if (!isMobile()) openGroup(group); });
    }
    group.addEventListener("focusout", event => {
      if (!group.contains(event.relatedTarget) && !isMobile()) {
        const timer = window.setTimeout(() => setGroupOpen(group, false, false), 250);
        closeTimers.set(group, timer);
      }
    });
  });

  document.addEventListener("click", event => {
    if (!header.contains(event.target) && !backdrop.contains(event.target)) closeGroups();
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") {
      closeGroups();
      if (isMobile() && nav.classList.contains("open")) closeNav();
    }
  });
  window.addEventListener("resize", () => {
    if (!isMobile() && nav.classList.contains("open")) closeNav();
    if (!isMobile()) unlockPageScroll();
  });

  const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"
  }[ch]));
  const cat = value => {
    const s = String(value || "").toLowerCase();
    if (/mobile|android|apk/.test(s)) return "mobile";
    if (/cloud|aws|azure|gcp/.test(s)) return "cloud";
    if (/security analysis/.test(s)) return "analysis";
    if (/web|api|identity|authentication/.test(s)) return "web";
    return "other";
  };
  const formatNavDate = value => {
    const match = String(value || "").match(/^(\d{4})-(\d{2})-(\d{2})/);
    if (!match) return "";
    const months = ["JAN","FEB","MAR","APR","MAY","JUN","JUL","AUG","SEP","OCT","NOV","DEC"];
    return match[3] + " " + (months[Number(match[2]) - 1] || "") + " " + match[1];
  };
  const latestHtml = (items, fallback, kind) => items.slice(0,4).map(item => {
    const label = esc(item.title || item.id || "Security report");
    const meta = esc([item.id,item.severity || item.category,formatNavDate(item.date)].filter(Boolean).join(" · "));
    return '<a class="site-mega-report" href="' + esc(item.url || fallback) + '"><b>' + label + '</b><small>' + meta + '</small></a>';
  }).join("") || '<a class="site-mega-report" href="' + fallback + '"><b>View all ' + kind + '</b><small>Open the complete archive</small></a>';

  Promise.all([
    fetch("/archive.json",{cache:"no-store"}).then(r=>r.ok?r.json():[]),
    fetch("/intelligence.json",{cache:"no-store"}).then(r=>r.ok?r.json():[])
  ]).then(([archive,intel]) => {
    if (Array.isArray(archive)) {
      const counts={web:0,mobile:0,cloud:0,analysis:0};
      archive.forEach(item=>{
        const key=cat(item.category); if (Object.prototype.hasOwnProperty.call(counts,key)) counts[key]++;
      });
      Object.entries(counts).forEach(([key,count])=>{
        document.querySelectorAll('[data-category-count="'+key+'"]').forEach(node=>node.textContent=String(count).padStart(2,"0"));
      });
      const latest=document.querySelector('[data-nav-latest="bug"]');
      if(latest)latest.innerHTML=latestHtml(archive.filter(item=>item.content_type!=="intelligence"),"/#research","writeups");
    }
    if (Array.isArray(intel)) {
      const counts={critical:0,high:0,medium:0,low:0};
      intel.forEach(item=>{const key=String(item.severity||"").toLowerCase();if(Object.prototype.hasOwnProperty.call(counts,key))counts[key]++;});
      Object.entries(counts).forEach(([key,count])=>{
        document.querySelectorAll('[data-severity-count="'+key+'"]').forEach(node=>node.textContent=count===0?"Coming soon":String(count).padStart(2,"0"));
      });
      const latest=document.querySelector('[data-nav-latest="cve"]');
      if(latest)latest.innerHTML=latestHtml(intel,"/security-intelligence.html","CVE reports");
    }
  }).catch(()=>{});
})();
