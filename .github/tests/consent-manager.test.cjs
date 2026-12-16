const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const source = fs.readFileSync("assets/hacklogs-consent.js", "utf8");
const STORAGE_KEY = "hacklogs-consent-v1";

class FakeElement {
  constructor(tagName, document) {
    this.tagName = tagName.toUpperCase();
    this.document = document;
    this.children = [];
    this.parentNode = null;
    this.listeners = Object.create(null);
    this.attributes = Object.create(null);
    this.dataset = Object.create(null);
    this.style = {};
    this.className = "";
    this.classList = {
      add: (...names) => {
        const values = new Set(this.className.split(/\s+/).filter(Boolean));
        names.forEach(name => values.add(name));
        this.className = [...values].join(" ");
      },
      remove: (...names) => {
        const remove = new Set(names);
        this.className = this.className.split(/\s+/).filter(name => name && !remove.has(name)).join(" ");
      },
      contains: name => this.className.split(/\s+/).includes(name)
    };
    this.hidden = false;
    this.open = false;
    this.checked = false;
    this.isConnected = true;
    this.textContent = "";
    this.src = "";
    this.async = false;
  }

  set innerHTML(value) {
    this._innerHTML = value;
    this.children = [];
    const addParsed = (tag, attrs) => {
      const node = new FakeElement(tag, this.document);
      for (const match of attrs.matchAll(/([\w-]+)(?:\s*=\s*"([^"]*)")?/g)) {
        const key = match[1];
        const val = match[2] ?? "";
        node.setAttribute(key, val);
      }
      if (/\bchecked\b/.test(attrs)) node.checked = true;
      this.appendChild(node);
      return node;
    };
    for (const match of value.matchAll(/<input\b([^>]*)>/gi)) addParsed("input", match[1]);
    for (const match of value.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/gi)) {
      const button = addParsed("button", match[1]);
      button.textContent = match[2].replace(/<[^>]+>/g, "").trim();
    }
    for (const match of value.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)) {
      const anchor = addParsed("a", match[1]);
      anchor.textContent = match[2].replace(/<[^>]+>/g, "").trim();
    }
    if (this.classList.contains("site-bottom-ad")) {
      const slot = new FakeElement("div", this.document);
      slot.className = "site-bottom-ad-slot";
      this.appendChild(slot);
    }
  }

  get innerHTML() { return this._innerHTML || ""; }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
    if (name.startsWith("data-")) {
      const key = name.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[key] = String(value);
    }
    if (name === "class") this.className = String(value);
    if (name === "id") this.id = String(value);
    if (name === "src") this.src = String(value);
  }

  removeAttribute(name) {
    delete this.attributes[name];
    if (name === "open") this.open = false;
  }

  appendChild(child) {
    child.parentNode = this;
    child.isConnected = true;
    this.children.push(child);
    return child;
  }

  insertBefore(child, reference) {
    child.parentNode = this;
    child.isConnected = true;
    const index = this.children.indexOf(reference);
    if (index < 0) this.children.push(child);
    else this.children.splice(index, 0, child);
    return child;
  }

  remove() {
    if (this.parentNode) {
      this.parentNode.children = this.parentNode.children.filter(child => child !== this);
    }
    this.parentNode = null;
    this.isConnected = false;
  }

  addEventListener(type, callback) {
    (this.listeners[type] ||= []).push(callback);
  }

  dispatch(type, target = this) {
    const event = {
      target,
      preventDefault() {},
      stopPropagation() {}
    };
    for (const callback of this.listeners[type] || []) callback(event);
  }

  closest(selector) {
    if (selector === "[data-hl-consent-action]" && this.dataset.hlConsentAction !== undefined) return this;
    if (selector === "[data-hl-open-consent]" && this.dataset.hlOpenConsent !== undefined) return this;
    return null;
  }

  matches(selector) {
    if (selector.startsWith(".")) return this.classList.contains(selector.slice(1));
    if (selector === ".footer-bottom") return this.classList.contains("footer-bottom");
    if (selector === "[data-hl-ad-slot]") return this.dataset.hlAdSlot !== undefined;
    if (selector === ".site-bottom-ad-slot") return this.classList.contains("site-bottom-ad-slot");
    if (selector === "[data-hl-open-consent]") return this.dataset.hlOpenConsent !== undefined;
    const scriptMatch = selector.match(/^script\[data-hl-consent-script="([^"]+)"\]$/);
    if (scriptMatch) return this.tagName === "SCRIPT" && this.dataset.hlConsentScript === scriptMatch[1];
    const idMatch = selector.match(/^#([\w-]+)$/);
    if (idMatch) return this.id === idMatch[1];
    return false;
  }

  querySelector(selector) {
    for (const child of this.children) {
      if (child.matches(selector)) return child;
      const nested = child.querySelector(selector);
      if (nested) return nested;
    }
    return null;
  }

  focus() { this.document.activeElement = this; }
  showModal() { this.open = true; this.setAttribute("open", ""); }
  close() { this.open = false; this.removeAttribute("open"); }
}

class FakeDocument {
  constructor(pathname = "/") {
    this.readyState = "complete";
    this.listeners = Object.create(null);
    this.activeElement = null;
    this.documentElement = new FakeElement("html", this);
    this.documentElement.dataset = Object.create(null);
    this.head = new FakeElement("head", this);
    this.body = new FakeElement("body", this);
    this.footer = new FakeElement("footer", this);
    this.footer.className = "site-footer";
    const footerBottom = new FakeElement("div", this);
    footerBottom.className = "footer-bottom";
    this.footer.appendChild(footerBottom);
    this.body.appendChild(this.footer);
    this.locationPath = pathname;
  }

  createElement(tagName) { return new FakeElement(tagName, this); }
  addEventListener(type, callback) { (this.listeners[type] ||= []).push(callback); }

  querySelector(selector) {
    if (selector === ".site-footer") return this.footer;
    const inBody = this.body.querySelector(selector);
    if (inBody) return inBody;
    return this.head.querySelector(selector);
  }
}

function createEnvironment(initialStorage = null) {
  const document = new FakeDocument("/");
  const values = new Map();
  if (initialStorage) values.set(STORAGE_KEY, JSON.stringify(initialStorage));
  const localStorage = {
    getItem: key => values.has(key) ? values.get(key) : null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: key => values.delete(key)
  };
  const reloads = [];
  const window = {
    location: { pathname: "/", reload: () => reloads.push(true) }
  };
  const context = vm.createContext({ window, document, localStorage, Date, console, encodeURIComponent });
  vm.runInContext(source, context, { filename: "hacklogs-consent.js" });
  return { window, document, localStorage, values, reloads };
}

function findAction(element, action) {
  return element.children.find(child => child.dataset.hlConsentAction === action);
}

function getScripts(document, kind) {
  return document.head.children.filter(child => child.tagName === "SCRIPT" && child.dataset.hlConsentScript === kind);
}

test("first visit is pending and requests neither optional service", () => {
  const env = createEnvironment();
  const banner = env.document.body.querySelector(".hl-consent-banner");
  assert.ok(banner, "first visit should show the privacy banner");
  assert.equal(env.document.documentElement.dataset.hlConsent, "pending");
  assert.equal(getScripts(env.document, "analytics").length, 0);
  assert.equal(getScripts(env.document, "ads").length, 0);
  assert.ok(env.document.body.querySelector("[data-hl-ad-slot]"), "eligible content pages receive an empty slot");
});

test("Reject optional saves denial and does not request GA or the ad loader", () => {
  const env = createEnvironment();
  const banner = env.document.body.querySelector(".hl-consent-banner");
  banner.dispatch("click", findAction(banner, "reject"));
  const saved = JSON.parse(env.localStorage.getItem(STORAGE_KEY));
  assert.equal(saved.analytics, false);
  assert.equal(saved.ads, false);
  assert.equal(banner.hidden, true);
  assert.equal(getScripts(env.document, "analytics").length, 0);
  assert.equal(getScripts(env.document, "ads").length, 0);
});

test("Accept all requests optional loaders only after the explicit choice", () => {
  const env = createEnvironment();
  const banner = env.document.body.querySelector(".hl-consent-banner");
  banner.dispatch("click", findAction(banner, "accept"));
  assert.equal(JSON.parse(env.localStorage.getItem(STORAGE_KEY)).analytics, true);
  assert.equal(JSON.parse(env.localStorage.getItem(STORAGE_KEY)).ads, true);
  const ga = getScripts(env.document, "analytics")[0];
  const ads = getScripts(env.document, "ads")[0];
  assert.ok(ga?.src.includes("googletagmanager.com/gtag/js"));
  assert.ok(ads?.src.includes("/assets/hacklogs-ads.js"));
  let adsConsent;
  env.window.HackLogsAds = { setConsent: value => { adsConsent = value; } };
  ads.dispatch("load");
  assert.equal(adsConsent, true);
  ga.dispatch("load");
  const commands = env.window.dataLayer.map(args => Array.from(args));
  assert.ok(commands.some(args => args[0] === "consent" && args[1] === "default" && args[2].analytics_storage === "denied"));
  assert.ok(commands.some(args => args[0] === "config" && args[1] === "G-S5T1M15MJ4"));
});

test("Customize saves the exact independent Analytics and Advertising choices", () => {
  const env = createEnvironment();
  const banner = env.document.body.querySelector(".hl-consent-banner");
  banner.dispatch("click", findAction(banner, "customize"));
  const dialog = env.document.body.querySelector(".hl-consent-dialog");
  assert.ok(dialog?.open, "Customize should open the settings dialog");
  const analytics = dialog.querySelector("#hl-consent-analytics");
  const ads = dialog.querySelector("#hl-consent-ads");
  analytics.checked = true;
  ads.checked = false;
  dialog.dispatch("click", findAction(dialog, "save"));
  const saved = JSON.parse(env.localStorage.getItem(STORAGE_KEY));
  assert.equal(saved.analytics, true);
  assert.equal(saved.ads, false);
  assert.equal(getScripts(env.document, "analytics").length, 1);
  assert.equal(getScripts(env.document, "ads").length, 0);
});

test("revoking while optional scripts are loading cannot turn either service back on", () => {
  const env = createEnvironment();
  const banner = env.document.body.querySelector(".hl-consent-banner");
  banner.dispatch("click", findAction(banner, "accept"));
  const ga = getScripts(env.document, "analytics")[0];
  const ads = getScripts(env.document, "ads")[0];

  env.window.HackLogsConsent.save({ analytics: false, ads: false });
  let adsConsent = null;
  env.window.HackLogsAds = { setConsent: value => { adsConsent = value; } };
  ads.dispatch("load");
  ga.dispatch("load");

  assert.equal(adsConsent, false, "ads loader must use the current saved choice");
  const commands = env.window.dataLayer.map(args => Array.from(args));
  assert.equal(commands.some(args => args[0] === "config" && args[1] === "G-S5T1M15MJ4"), false,
    "GA config must not run if consent was revoked during the download");
  assert.ok(commands.some(args => args[0] === "consent" && args[1] === "update" && args[2].analytics_storage === "denied"));
});

test("a failed first-party advertising loader can be retried on the next opt-in", () => {
  const env = createEnvironment();
  const banner = env.document.body.querySelector(".hl-consent-banner");
  banner.dispatch("click", findAction(banner, "accept"));
  const first = getScripts(env.document, "ads")[0];
  first.dispatch("error");
  env.window.HackLogsConsent.save({ analytics: false, ads: true });
  const remaining = getScripts(env.document, "ads");
  assert.equal(remaining.length, 1);
  assert.notEqual(remaining[0], first);
});

test("future-dated stored consent is discarded and does not activate optional services", () => {
  const env = createEnvironment({
    version: 1,
    updatedAt: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    analytics: true,
    ads: true
  });
  assert.ok(env.document.body.querySelector(".hl-consent-banner"));
  assert.equal(getScripts(env.document, "analytics").length, 0);
  assert.equal(getScripts(env.document, "ads").length, 0);
  assert.equal(env.localStorage.getItem(STORAGE_KEY), null);
});
