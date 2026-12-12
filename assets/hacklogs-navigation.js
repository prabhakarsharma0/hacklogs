(() => {
  "use strict";
  const nav = document.getElementById("nav");
  const menu = document.getElementById("menu");
  if (!nav) return;
  const groups = [...nav.querySelectorAll("[data-menu-group]")];
  const mobile = () => window.matchMedia("(max-width: 920px)").matches;
  function closeGroups(keep) {
    groups.forEach(group => {
      if (group === keep) return;
      group.classList.remove("is-open");
      const trigger = group.querySelector(".site-nav-trigger");
      const panel = group.querySelector(".site-mega");
      if (trigger) trigger.setAttribute("aria-expanded","false");
      if (panel) panel.hidden = true;
    });
  }
  function openGroup(group) {
    closeGroups(group);
    group.classList.add("is-open");
    const trigger = group.querySelector(".site-nav-trigger");
    const panel = group.querySelector(".site-mega");
    if (trigger) trigger.setAttribute("aria-expanded","true");
    if (panel) panel.hidden = false;
  }
  function closeNav() {
    nav.classList.remove("open");
    if (menu) { menu.setAttribute("aria-expanded","false"); menu.textContent = "MENU +"; }
    closeGroups();
  }
  document.addEventListener("click", event => {
    const button = event.target.closest("#menu");
    if (!button) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const open = !nav.classList.contains("open");
    nav.classList.toggle("open",open);
    button.setAttribute("aria-expanded",String(open));
    button.textContent = open ? "CLOSE −" : "MENU +";
    if (!open) closeGroups();
  }, true);
  nav.addEventListener("click", event => {
    const trigger = event.target.closest(".site-nav-trigger");
    if (trigger) {
      event.preventDefault();
      const group = trigger.closest("[data-menu-group]");
      if (group.classList.contains("is-open")) closeGroups(); else openGroup(group);
      return;
    }
    if (event.target.closest("a")) {
      closeGroups();
      if (mobile()) closeNav();
    }
  });
  groups.forEach(group => {
    group.addEventListener("mouseenter", () => { if (!mobile()) openGroup(group); });
    group.addEventListener("mouseleave", () => { if (!mobile()) closeGroups(); });
    const trigger = group.querySelector(".site-nav-trigger");
    if (trigger) trigger.addEventListener("focus", () => openGroup(group));
  });
  document.addEventListener("click", event => { if (!event.target.closest(".site-header")) closeGroups(); });
  document.addEventListener("keydown", event => { if (event.key === "Escape") { closeGroups(); if (mobile()) closeNav(); } });

  const esc = value => String(value ?? "").replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
  const cat = value => {
    const s = String(value || "").toLowerCase();
    if (/mobile|android|apk/.test(s)) return "mobile";
    if (/cloud|aws|azure|gcp/.test(s)) return "cloud";
    if (/web|api|identity|authentication/.test(s)) return "web";
    return "other";
  };
  const latestHtml = (items, fallback) => items.slice(0,4).map(item => {
    const label = esc(item.title || item.id || "Security report");
    const meta = esc([item.id,item.severity || item.category,item.date].filter(Boolean).join(" · "));
    return '<a class="site-mega-report" href="' + esc(item.url || fallback) + '"><b>' + label + '</b><small>' + meta + '</small></a>';
  }).join("") || '<a class="site-mega-report" href="' + fallback + '"><b>View all reports</b><small>Open the full archive</small></a>';
  Promise.all([
    fetch("/archive.json",{cache:"no-store"}).then(r=>r.ok?r.json():[]),
    fetch("/intelligence.json",{cache:"no-store"}).then(r=>r.ok?r.json():[])
  ]).then(([archive,intel]) => {
    if (Array.isArray(archive)) {
      const counts={web:0,mobile:0,cloud:0};
      archive.filter(item=>item.content_type!=="intelligence").forEach(item=>{const key=cat(item.category);if(counts[key]!==undefined)counts[key]++;});
      Object.entries(counts).forEach(([key,count])=>document.querySelectorAll('[data-category-count="'+key+'"]').forEach(node=>node.textContent=String(count).padStart(2,"0")));
      const recent=document.querySelector('[data-nav-latest="bug"]');
      if(recent)recent.innerHTML=latestHtml(archive.filter(item=>item.content_type!=="intelligence"),"/#research");
    }
    if (Array.isArray(intel)) {
      const counts={critical:0,high:0,medium:0,low:0};
      intel.forEach(item=>{const key=String(item.severity||"").toLowerCase();if(counts[key]!==undefined)counts[key]++;});
      Object.entries(counts).forEach(([key,count])=>document.querySelectorAll('[data-severity-count="'+key+'"]').forEach(node=>node.textContent=String(count).padStart(2,"0")));
      const recent=document.querySelector('[data-nav-latest="cve"]');
      if(recent)recent.innerHTML=latestHtml(intel,"/security-intelligence.html");
    }
  }).catch(()=>{});
})();
