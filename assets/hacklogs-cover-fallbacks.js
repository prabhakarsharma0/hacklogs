(() => {
  "use strict";
  const xml = value => String(value || "").replace(/[&<>"']/g, char => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;"
  }[char]));

  function makeCover(title, category, index) {
    const cleanTitle = String(title || "FIELD NOTES").replace(/\s+/g, " ").trim().slice(0, 84);
    const parts = cleanTitle.split(" ");
    const lines = [];
    let line = "";
    for (const part of parts) {
      if ((line + " " + part).trim().length > 27 && line) { lines.push(line); line = part; }
      else line = (line + " " + part).trim();
    }
    if (line) lines.push(line);
    const titleSvg = lines.slice(0, 2).map((value, i) =>
      '<text x="76" y="' + (455 + i * 58) + '" fill="#f2f2f2" font-family="Inter,Arial,sans-serif" font-size="43" font-weight="700" letter-spacing="-1.8">' + xml(value) + '</text>'
    ).join("");
    const seed = Array.from(cleanTitle).reduce((sum, char) => sum + char.charCodeAt(0), 0);
    const x = 790 + (seed % 120), y = 310 + (seed % 70), rotation = (seed % 28) - 14;
    const serial = String((index || seed) % 99 + 1).padStart(2, "0");
    const label = xml(String(category || "FIELD REPORT").toUpperCase().slice(0, 28));
    const svg =
      '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="675" viewBox="0 0 1200 675">' +
      '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#242824"/><stop offset=".52" stop-color="#151915"/><stop offset="1" stop-color="#0b0e0c"/></linearGradient>' +
      '<radialGradient id="glow"><stop stop-color="#caff00" stop-opacity=".22"/><stop offset="1" stop-color="#caff00" stop-opacity="0"/></radialGradient>' +
      '<pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M32 0H0V32" fill="none" stroke="#caff00" stroke-opacity=".11" stroke-width="1"/></pattern></defs>' +
      '<rect width="1200" height="675" fill="url(#bg)"/><rect width="1200" height="675" fill="url(#grid)" opacity=".7"/>' +
      '<ellipse cx="' + x + '" cy="' + y + '" rx="360" ry="300" fill="url(#glow)"/>' +
      '<g transform="translate(' + x + ' ' + y + ') rotate(' + rotation + ')" fill="none" stroke="#caff00">' +
      '<circle r="205" stroke-opacity=".45" stroke-width="2"/><circle r="155" stroke-opacity=".28" stroke-width="1.5" stroke-dasharray="6 9"/>' +
      '<circle r="96" stroke-opacity=".62" stroke-width="2"/><path d="M-270 0H270M0-270V270" stroke-opacity=".3"/>' +
      '<path d="M-185 -185L185 185M185 -185L-185 185" stroke-opacity=".18"/>' +
      '<path d="M0-230L28-28 230 0 28 28 0 230 -28 28 -230 0 -28 -28Z" stroke-opacity=".65" stroke-width="1.5"/>' +
      '<circle r="13" fill="#caff00" fill-opacity=".9" stroke="none"/></g>' +
      '<g fill="#caff00" font-family="ui-monospace,Consolas,monospace"><text x="76" y="78" font-size="17" letter-spacing="4">H/  HACKLOGS — FIELD NOTES</text>' +
      '<text x="1080" y="82" font-size="17" text-anchor="end" letter-spacing="3">' + serial + '</text></g>' +
      '<path d="M76 110H1124" stroke="#caff00" stroke-opacity=".35"/>' +
      '<text x="76" y="390" fill="#caff00" font-family="ui-monospace,Consolas,monospace" font-size="17" letter-spacing="3">' + label + '</text>' +
      titleSvg + '<path d="M76 595H1124" stroke="#caff00" stroke-opacity=".3"/>' +
      '<text x="76" y="628" fill="#a9b1a8" font-family="ui-monospace,Consolas,monospace" font-size="13" letter-spacing="3">RECON  /  VALIDATE  /  DISCLOSE</text>' +
      '<text x="1124" y="628" fill="#caff00" font-family="ui-monospace,Consolas,monospace" font-size="13" text-anchor="end" letter-spacing="2">HACKLOGS.COM</text></svg>';
    return "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
  }

  function detailsFor(img) {
    const card = img.closest(".report, .hl-work-card, .home-cve-card, .intel-card, .cve-card, .article-cover");
    const heading = card && card.querySelector("h1,h2,h3,h4");
    const category = card && card.querySelector(".report-top b,.hl-work-meta b,.severity,.category,.eyebrow");
    const ordinal = card ? Array.from(card.parentElement ? card.parentElement.children : []).indexOf(card) + 1 : 1;
    return {
      title: (heading && heading.textContent.trim()) || img.alt || "HackLogs field report",
      category: category ? category.textContent.trim() : "Field Report",
      ordinal
    };
  }

  function armImage(img) {
    if (!img || img.dataset.hacklogsFallbackBound === "true") return;
    img.dataset.hacklogsFallbackBound = "true";
    // Branch previews do not receive production's generated cover-asset bundle.
    // Reuse the exact live cover URL while previewing; production keeps its original relative URL.
    const coverPath = img.getAttribute("data-source-cover") || img.getAttribute("src") || "";
    if (location.hostname.endsWith(".hacklogs.pages.dev") && coverPath.startsWith("/assets/covers/")) {
      img.src = "https://hacklogs.com" + coverPath;
    }
    img.addEventListener("error", () => {
      if (img.dataset.hacklogsFallbackUsed === "true") return;
      img.dataset.hacklogsFallbackUsed = "true";
      const item = detailsFor(img);
      img.src = makeCover(item.title, item.category, item.ordinal);
    }, { once: true });
  }

  function fillArticleCover() {
    const cover = document.querySelector(".article-cover");
    const title = document.querySelector("#title");
    if (!cover || cover.querySelector("img") || !title || !title.textContent.trim()) return;
    const img = document.createElement("img");
    img.alt = title.textContent.trim() + " — HackLogs research cover";
    img.loading = "eager";
    img.decoding = "async";
    const metadata = window.HACKLOGS_STATIC_ARTICLE && window.HACKLOGS_STATIC_ARTICLE.meta
      ? window.HACKLOGS_STATIC_ARTICLE.meta
      : {};
    const authoredCover = String(metadata.cover_image || "").trim();
    if (authoredCover.startsWith("/") && !authoredCover.startsWith("//")) {
      img.src = authoredCover;
    } else {
      img.src = makeCover(title.textContent, document.querySelector("#category")?.textContent || "Field Report", 1);
    }
    cover.appendChild(img);
    armImage(img);
  }

  function scan() {
    document.querySelectorAll(".report-art img,.hl-work-art img,.home-cve-cover img,.intel-card-cover img,.intel-card img,.cve-card img,.article-cover img").forEach(armImage);
    fillArticleCover();
  }

  scan();
  const observer = new MutationObserver(scan);
  observer.observe(document.documentElement, { childList: true, subtree: true, characterData: true });
  document.addEventListener("DOMContentLoaded", scan, { once: true });
})();