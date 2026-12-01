// Allowed Sources Finder: reads an app's extension files and lists the outside servers they use.
// Pure module: no DOM, no network. scan(files, consoleText) -> report; toToml(report, opts) -> text.
// Rules come from Shopify's pages, read 29 Nov 2026:
//   shopify.dev/docs/apps/build/cli-for-apps/app-configuration#network_access
//   shopify.dev/docs/apps/build/security/storefront/declare-network-access

/** The safe line for both lists. Shopify's pages disagree (all read 29 Nov 2026): the changelog post says "up to 20",
 *  a Shopify staff reply in community.shopify.dev/t/39655 says "a separate 20-entry limit", and the configuration
 *  reference says "array of up to 30". Show the lower number until the pages agree. Change it here only. */
export const LIMIT = 20;
export const LIMIT_REFERENCE = 30;
export const LIMIT_SOURCE = "Shopify's changelog post (shopify.dev/changelog/posts/secure-your-app-with-network-access-hosts-in-shopify-app-toml) says \"up to 20\" for each list, and a Shopify staff reply in the developer forum (community.shopify.dev/t/39655) says each list has \"a separate 20-entry limit\" and that the team is working on raising it.";
export const LIMIT_FORUM = "Shopify's app configuration reference (shopify.dev/docs/apps/build/cli-for-apps/app-configuration#network_access) names a higher number: \"array of up to 30\". All read 29 Nov 2026.";

export const DOCS = {
  declare: "https://shopify.dev/docs/apps/build/security/storefront/declare-network-access",
  reference: "https://shopify.dev/docs/apps/build/cli-for-apps/app-configuration#network_access",
  security: "https://shopify.dev/docs/apps/build/security",
  read: "read 29 Nov 2026",
};

export const QUOTES = {
  fonts: "The console doesn't warn about Google Fonts. If your app uses them, then add both `https://fonts.googleapis.com` and `https://fonts.gstatic.com` to `allowed_sources`.",
  wildcard: "To cover the subdomains of a host, start it with `*.`, such as `https://*.cdn.app.example.com`. The wildcard doesn't cover `https://cdn.app.example.com` itself.",
  origin: "Use a lowercase HTTPS origin with no path or trailing slash, such as `https://api.app.example.com`. If you include a port, then don't use the default port `443`.",
  shared: "Don't use IP addresses, `localhost`, Shopify domains, or a domain that many owners share, such as `https://s3.amazonaws.com` or `https://*.amazonaws.com`.",
  navHost: "Use a lowercase host name with no scheme, port, path, or wildcard, such as `app.example.com`.",
  navBad: "Don't use IP addresses. Don't use a public suffix on its own, such as `github.io`. Don't use `localhost`. Don't use Shopify domains, such as `myshopify.com` or `shopifycdn.com`.",
  shopifyServes: "Leave out anything that Shopify serves, such as the files in a theme app extension's `assets` folder. Leave out your app proxy URL too: the store serves app proxy pages from its own domain.",
};

export const READ_EXT = /\.(liquid|html?|js|mjs|cjs|ts|mts|cts|jsx|tsx|css|scss|json)$/i;

// Hosts Shopify runs. The reference names myshopify.com and shopifycdn.com; the rest are Shopify's own domains.
const SHOPIFY_BASES = ["shopify.com", "myshopify.com", "shopifycdn.com", "shopifycdn.net", "shopifycloud.com", "shopifysvc.com", "shopify.dev", "shop.app", "shopifypreview.com"];
// Domains many owners share: never list them bare and never put a wildcard over them.
const SHARED = ["amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "github.io", "githubusercontent.com", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev",
  "workers.dev", "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net", "blob.core.windows.net", "googleusercontent.com", "storage.googleapis.com",
  "onrender.com", "fly.dev", "up.railway.app", "railway.app", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt", "jsdelivr.net", "unpkg.com",
  "blogspot.com", "wixsite.com", "webflow.io", "glitch.me", "surge.sh", "r2.dev", "run.app", "cloudfunctions.net", "azureedge.net",
  "azurestaticapps.net", "b-cdn.net", "fastly.net", "akamaized.net", "digitaloceanspaces.com", "supabase.co", "firebasestorage.app"];
const TUNNELS = ["ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt"];
// Two-part public suffixes a wildcard must never sit on.
export const SUFFIX2 = /^(co|com|org|net|gov|edu|ac|or|ne)\.[a-z]{2}$/;
const DOC_HOSTS = /(^|\.)(example\.(com|org|net)|[a-z0-9-]+\.(example|invalid|test|localhost))$/;
// Only Liquid values that are always the store's own address. Settings, metafields and any other object go to "check by hand".
const STORE_LIQUID = /^\s*(shop\.(url|secure_url|domain|permanent_domain)\b(?!\.)|routes\.[a-z_]+\b(?!\.)|request\.(origin|host|path)\b(?!\.)|canonical_url\b|(product|collection|page|article|blog|variant|line_item|search)\.url\b(?!\.))/;
const ASSET_FILTER = /\|\s*(asset_url|asset_img_url|file_url|file_img_url|image_url|img_url|shopify_asset_url|global_asset_url|font_url|payment_type_img_url)\b/;
const STORE_JS = /^(?:window\.)?(?:Shopify\.routes|Shopify\.shop|location\.origin|document\.location\.origin|window\.location\.origin)\b/;
const PROXY_PATH = /^\/(apps|a|community|tools)\//;

const ends = (host, base) => host === base || host.endsWith("." + base);
export const isShopify = (host) => SHOPIFY_BASES.some((b) => ends(host, b));
export const isIp = (host) => /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
export const isLocal = (host) => host === "localhost" || host.endsWith(".localhost");
export const isShared = (host) => SHARED.includes(host);

function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return (pos) => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (starts[m] <= pos) lo = m; else hi = m - 1; } return lo + 1; };
}

/** Comment ranges for a JS-like or CSS text, respecting strings. Returns [[start, end], ...] offset by base. */
function codeComments(text, base, css) {
  const out = []; let i = 0; const n = text.length;
  while (i < n) {
    const c = text[i], d = text[i + 1];
    if (c === "/" && d === "*") { const e = text.indexOf("*/", i + 2); const end = e < 0 ? n : e + 2; out.push([base + i, base + end]); i = end; continue; }
    if (c === "/" && d === "/") {
      const prev = text[i - 1];
      if (prev !== ":" && prev !== "\\") { const e = text.indexOf("\n", i); const end = e < 0 ? n : e; if (!css || !/url\($|['"]$/.test(text.slice(Math.max(0, i - 5), i))) out.push([base + i, base + end]); i = end; continue; }
    }
    if (c === "'" || c === '"' || c === "`") {
      let j = i + 1;
      while (j < n && text[j] !== c) { if (text[j] === "\\") j++; else if (c !== "`" && text[j] === "\n") break; j++; }
      i = j + 1; continue;
    }
    i++;
  }
  return out;
}

const fileKind = (p) => (/\.(liquid|html?)$/i.test(p) ? "markup" : /\.s?css$/i.test(p) ? "css" : /\.json$/i.test(p) ? "json" : "code");

function commentRanges(path, text) {
  const k = fileKind(path);
  if (k === "json") return [];
  if (k === "code") return codeComments(text, 0, false);
  if (k === "css") return codeComments(text, 0, true);
  const out = [];
  for (const m of text.matchAll(/<!--[\s\S]*?(-->|$)/g)) out.push([m.index, m.index + m[0].length]);
  for (const m of text.matchAll(/\{%-?\s*comment\s*-?%\}[\s\S]*?(\{%-?\s*endcomment\s*-?%\}|$)/g)) out.push([m.index, m.index + m[0].length]);
  for (const m of text.matchAll(/\{%-?\s*#[\s\S]*?-?%\}/g)) out.push([m.index, m.index + m[0].length]);
  for (const m of text.matchAll(/<(script|style)\b[^>]*>([\s\S]*?)<\/\1\s*>/gi)) {
    const inner = m[2], at = m.index + m[0].indexOf(">") + 1;
    out.push(...codeComments(inner, at, m[1].toLowerCase() === "style"));
  }
  return out;
}

/** Read one argument at pos: a string, the static head of a template, or an expression. */
export function readArg(text, pos) {
  const c = text[pos];
  if (c === "'" || c === '"') {
    let j = pos + 1; while (j < text.length && text[j] !== c && text[j] !== "\n") { if (text[j] === "\\") j++; j++; }
    const value = text.slice(pos + 1, j);
    const after = text.slice(j + 1).match(/^\s*(\+)?/);
    return { start: pos + 1, value, form: "lit", joined: !!after[1] };
  }
  if (c === "`") {
    let j = pos + 1; while (j < text.length && text[j] !== "`" && !(text[j] === "$" && text[j + 1] === "{")) { if (text[j] === "\\") j++; j++; }
    return { start: pos + 1, value: text.slice(pos + 1, j), form: "tpl", joined: text[j] === "$" };
  }
  const m = text.slice(pos, pos + 120).match(/^[^,;)\n]*/);
  return { start: pos, value: (m ? m[0] : "").trim(), form: "expr", joined: false };
}

const PLAIN = /^[a-z][a-z0-9+.-]*:/i;

/**
 * Sort one address into: { list: "source"|"nav", origin|host } or { left: reason } or { hand: reason } or null (ignore).
 * arg: { value, form, joined }.
 */
export function classify(arg, side) {
  let v = String(arg.value || "").trim();
  if (arg.form === "expr") {
    if (!v) return null;
    if (STORE_JS.test(v)) return { left: "The store's own address (read from the page at run time)" };
    if (/^\{\{/.test(v)) return liquid(v);
    return { hand: "Built at run time: the host comes from a variable, so a file scan cannot read it", value: v.slice(0, 80) };
  }
  if (!v && arg.joined) return { hand: "Built at run time: the host comes from a variable, so a file scan cannot read it", value: arg.form === "tpl" ? "`${...}`" : "\"\" + ..." };
  if (!v || v.startsWith("#") || v.startsWith("?")) return null;
  if (/^(data|blob):/i.test(v)) return { left: "data: and blob: addresses are made in the browser, not loaded from a server" };
  if (/^(mailto|tel|sms|javascript|about):/i.test(v)) return null;
  if (v.startsWith("{{") || v.startsWith("{%")) return liquid(v);
  if (/^\$\{|^\{/.test(v)) return { hand: "Built at run time: the host comes from a variable, so a file scan cannot read it", value: v.slice(0, 80) };
  if (v.startsWith("//")) v = "https:" + v;
  if (!PLAIN.test(v)) {
    if (PROXY_PATH.test(v)) return { left: "The app proxy address: the store serves app proxy pages from its own domain" };
    return { left: "Relative address: it loads from the store itself" };
  }
  const sm = v.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i);
  if (!sm) return null;
  const scheme = sm[1].toLowerCase(); let auth = sm[2];
  if (!["http", "https", "ws", "wss"].includes(scheme)) return null;
  if (/\{\{|\{%/.test(auth)) {
    if (auth.replace(/\{\{[\s\S]*?\}\}|\{%[\s\S]*?%\}/g, "").trim()) return { hand: "From a Liquid value or a merchant setting: part of the host is only known on the store", value: v.slice(0, 80) };
    return liquid(auth.slice(auth.indexOf("{")));
  }
  if (!auth || /\$\{|[+'"`\s]/.test(auth) || (arg.joined && (/[.-]$/.test(auth) || !/\.[a-z0-9-]{2,}(:\d+)?$/i.test(auth)))) {
    return { hand: "Built at run time: part of the host comes from a variable, so a file scan cannot read it", value: v.slice(0, 80) + (arg.joined ? (arg.form === "tpl" ? "${...}" : " + ...") : "") };
  }
  let u; try { u = new URL(`https://${auth}`); } catch { return { hand: "Not a valid address: check it by hand", value: v.slice(0, 80) }; }
  const host = u.hostname.toLowerCase().replace(/\.$/, ""), port = u.port;
  if (isShopify(host)) return { left: "Shopify serves it (a Shopify domain)" };
  if (isIp(host) || isLocal(host)) return { hand: "An IP address or localhost: Shopify's rules do not allow these. Use a host name you own", value: `${scheme}://${auth}` };
  if (side === "nav") {
    if (scheme === "ws" || scheme === "wss") return null;
    if (isShared(host)) return { hand: "A domain many owners share: Shopify's rules say to list only hosts you control or trust", value: host };
    return { list: "nav", host, http: scheme === "http" };
  }
  const origin = `https://${host}${port ? ":" + port : ""}`;
  if (scheme === "ws" || scheme === "wss") return { hand: "A WebSocket address: Shopify's rules ask for HTTPS origins and do not say how ws: or wss: is handled. Test it on a dev store with the Network access testing preview", value: `${scheme}://${host}${port ? ":" + port : ""}` };
  if (scheme === "http") return { hand: "An http: address: Shopify's rules ask for HTTPS origins. Move it to https: and list the https: origin", value: `http://${host}${port ? ":" + port : ""}` };
  if (TUNNELS.some((b) => ends(host, b))) return { hand: "A development tunnel: its address changes. List your real production host instead", value: origin };
  if (isShared(host)) return { hand: "A domain many owners share: Shopify's rules do not allow it. List the host that belongs to you, such as https://my-bucket.s3.amazonaws.com", value: origin };
  return { list: "source", origin };
}

function liquid(v) {
  const inner = v.replace(/^\{\{-?|-?\}\}$/g, "").trim();
  if (ASSET_FILTER.test(v)) return { left: "Shopify serves it (a Liquid asset filter such as asset_url)" };
  if (STORE_LIQUID.test(inner)) return { left: "The store's own address (a Liquid shop, routes or request value)" };
  return { hand: "From a Liquid value or a merchant setting: the host is only known on the store", value: v.slice(0, 80) };
}

const TAG_SRC = { script: "script src", img: "img src", source: "source src", video: "video src", audio: "audio src", track: "track src", iframe: "iframe src", embed: "embed src", input: "input src", frame: "iframe src" };
const LINK_RELS = /\b(stylesheet|preload|preconnect|modulepreload|prefetch|dns-prefetch|icon|manifest)\b/i;
const SCRIPTY = new Set(["Liquid script_tag", "script src", "import", "import()", "new Worker()", "importScripts()", "src set in code", "link rel=modulepreload"]);

const JS_PATTERNS = [
  [/\bfetch\s*\(\s*/g, "fetch()", "source"],
  [/\.open\s*\(\s*(['"`])(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\1\s*,\s*/gi, "XMLHttpRequest open()", "source"],
  [/\bsendBeacon\s*\(\s*/g, "navigator.sendBeacon()", "source"],
  [/\bnew\s+WebSocket\s*\(\s*/g, "new WebSocket()", "source"],
  [/\bnew\s+EventSource\s*\(\s*/g, "new EventSource()", "source"],
  [/\bnew\s+(?:Shared)?Worker\s*\(\s*/g, "new Worker()", "source"],
  [/\bimportScripts\s*\(\s*/g, "importScripts()", "source"],
  [/(?<![.\w@])import\s*\(\s*/g, "import()", "source"],
  [/(?<![.\w@])(?:import|export)\s+(?:[\w$*{}\s,]+?\s+from\s+)?(?=['"])/g, "import", "source"],
  [/\.src\s*=\s*(?!=)/g, "src set in code", "source"],
  [/\.setAttribute\s*\(\s*['"]src['"]\s*,\s*/g, "src set in code", "source"],
  [/@import\s+(?:url\(\s*)?/g, "CSS @import", "source"],
  [/(?<![\w-])url\(\s*/g, "CSS url()", "source"],
  [/\b(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*(?!=)/g, "location", "nav"],
  [/\blocation\.(?:assign|replace)\s*\(\s*/g, "location.assign()", "nav"],
  [/\b(?:window|globalThis)\.open\s*\(\s*/g, "window.open()", "nav"],
];

/** Scan one file. Calls add(kind, side, arg, pos) for every address found; returns nothing. */
function scanText(path, text, add) {
  const comments = commentRanges(path, text).sort((a, b) => a[0] - b[0]);
  const inComment = (p) => { for (const [s, e] of comments) { if (p < s) return false; if (p < e) return true; } return false; };
  const used = new Set();
  const take = (kind, side, arg, pos) => { if (used.has(arg.start)) return; used.add(arg.start); add(kind, side, arg, pos, inComment(pos)); };
  // Tags and attributes (Liquid, HTML, and HTML inside JS template strings).
  for (const m of text.matchAll(/<([a-zA-Z][\w-]*)\b((?:[^>"']|"[^"]*"|'[^']*')*)>/g)) {
    const tag = m[1].toLowerCase(), attrs = m[2], at = m.index + 1 + m[1].length;
    const get = {};
    for (const a of attrs.matchAll(/([\w:@.-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>"']+))/g)) {
      const name = a[1].toLowerCase(), val = a[3] ?? a[4] ?? a[5] ?? "", vpos = at + a.index + a[0].indexOf(a[2]) + (a[5] != null ? 0 : 1);
      get[name] = { val, vpos };
    }
    const one = (name, kind, side) => { const g = get[name]; if (g) take(kind, side, { start: g.vpos, value: g.val, form: "lit", joined: false }, g.vpos); };
    if (tag === "a" || tag === "area") one("href", tag === "a" ? "a href" : "area href", "nav");
    else if (tag === "link") { const rel = (get.rel?.val || "").toLowerCase(); const r = rel.match(LINK_RELS); if (r) one("href", `link rel=${r[1].toLowerCase()}`, "source"); }
    else if (tag === "form") one("action", "form action", "source");
    else if (tag === "object") one("data", "object data", "source");
    else if (get.src) one("src", TAG_SRC[tag] || `${tag} src`, "source");
    if (get.srcset) for (const part of get.srcset.val.split(",")) { const u = part.trim().split(/\s+/)[0]; if (u) { const p = get.srcset.vpos + get.srcset.val.indexOf(u); take(`${tag} srcset`, "source", { start: p, value: u, form: "lit", joined: false }, p); } }
    if (get.poster) one("poster", "video poster", "source");
  }
  // Liquid output tags: {{ 'https://...' | script_tag }}, and {{ 'file.css' | asset_url | stylesheet_tag }}.
  for (const m of text.matchAll(/\{\{-?\s*(['"])([^'"\n]*)\1([^}\n]*?)\|\s*(script_tag|stylesheet_tag|preload_tag|image_tag|img_tag)\b[^}\n]*\}\}/g)) {
    const start = m.index + m[0].indexOf(m[1]) + 1, tagKind = `Liquid ${m[4]}`;
    if (ASSET_FILTER.test(m[3])) take(tagKind, "source", { start, value: m[0], form: "lit", joined: false }, m.index);
    else take(tagKind, "source", { start, value: m[2], form: "lit", joined: false }, m.index);
  }
  for (const [re, kind, side] of JS_PATTERNS) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) {
      const pos = m.index + m[0].length;
      let arg = readArg(text, pos);
      if (kind === "CSS url()" && arg.form === "expr") { const e = text.slice(pos).match(/^[^)\n]*/)[0].trim(); arg = { start: pos, value: e, form: /^[\w.$]+$/.test(e) && !/[/.]/.test(e[0]) && !PLAIN.test(e) && !/\.\w+$/.test(e) && fileKind(path) !== "css" ? "expr" : "lit", joined: false }; }
      if (kind === "CSS @import" && arg.form === "expr") continue;
      take(kind, side, arg, m.index);
    }
  }
  // Any other full address in a string: maybe a host the code uses some other way.
  for (const m of text.matchAll(/["'`]((?:https?|wss?):\/\/[^"'`\s<>]+)/g)) {
    const start = m.index + 1; if (used.has(start)) continue;
    used.add(start); add("address in code", "other", { start, value: m[1], form: "lit", joined: false }, start, inComment(start));
  }
}

/** Parse pasted console text: Content Security Policy report-only warnings from Chrome, Firefox and Safari. */
export function parseConsole(text) {
  const out = [];
  const lines = String(text || "").split(/\r?\n/);
  const CH = /Refused to (?:load|connect to|frame|create a worker from|send form data to|execute|prefetch|load the[\w\s-]*?)\s*(?:the [\w-]+(?: [\w-]+)? |media from |manifest from |plugin data from |content from )?['"\u2018\u201c]?((?:https?|wss?):\/\/[^\s'"\u2019\u201d()<>,]+)/i;
  // Current Chrome: "Loading the script 'URL' violates the following Content Security Policy directive" (Chromium csp_directive_list.cc).
  const CH2 = /['"\u2018\u201c]((?:https?|wss?):\/\/[^\s'"\u2019\u201d()<>,]+)['"\u2019\u201d] violates the following Content Security Policy directive/i;
  // Current Firefox report-only: "would block the loading of a resource (script-src-elem) at URL" (csp.properties CSPROGenericViolation).
  const FF = /(?:observed|blocked|would block) the loading of a resource(?: \([\w-]+\))? at ((?:https?|wss?):\/\/[^\s'"\u2019\u201d()<>,]+)/i;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const m = line.match(FF) || line.match(CH2) || line.match(CH);
    if (!m) continue;
    const url = m[1].replace(/[.;:]+$/, "");
    const d = line.match(/directive:?\s*["'\u201c]?([a-z-]+-src(?:-elem|-attr)?|form-action|frame-ancestors)/i) || line.match(/\(["'\u201c\u201d\u2018\u2019]*([a-z-]+)["'\u201c\u201d\u2018\u2019]*\)/i) || line.match(/in (?:neither )?the ([a-z-]+) directive/i);
    out.push({ url, directive: d ? d[1].toLowerCase() : "", line: i + 1, browser: FF.test(line) ? "Firefox" : /appears? in (?:neither )?the/i.test(line) ? "Safari" : "Chrome" });
  }
  return out;
}

const MAX_WHERE = 50;

function entryOf(map, key) {
  let e = map.get(key);
  if (!e) { e = { key, kinds: new Map(), count: 0, where: [], files: false, console: false, scripts: false, added: "" }; map.set(key, e); }
  return e;
}
function bump(e, kind, file, line) {
  e.count++; e.kinds.set(kind, (e.kinds.get(kind) || 0) + 1);
  if (e.where.length < MAX_WHERE) e.where.push({ file, line });
}

/**
 * files: [{ path, text }]. consoleText: optional pasted console warnings. Returns the full report.
 */
export function scan(files, consoleText = "") {
  const sources = new Map(), nav = new Map(), left = new Map(), hand = new Map(), others = new Map();
  const leftOut = (reason, value, file, line) => { const g = left.get(reason) || { reason, count: 0, examples: [] }; g.count++; if (g.examples.length < 5) g.examples.push({ value, file, line }); left.set(reason, g); };
  const byHand = (reason, value, file, line, kind) => { const k = reason + "\n" + value; const g = hand.get(k) || { reason, value, kind, count: 0, where: [] }; g.count++; if (g.where.length < 10) g.where.push({ file, line }); hand.set(k, g); };
  for (const f of files) {
    const text = String(f.text || ""); const lineOf = lineIndex(text);
    scanText(f.path, text, (kind, side, arg, pos, comment) => {
      const line = lineOf(pos);
      if (comment) {
        const host = (String(arg.value).match(/^(?:[a-z]+:)?\/\/([^/?#:]+)/i) || [])[1] || "";
        if (!arg.value || !/[/.]/.test(arg.value)) return;
        leftOut(DOC_HOSTS.test(host.toLowerCase()) ? "An example or documentation host inside a comment" : "Inside a comment: commented-out code does not run", String(arg.value).slice(0, 80), f.path, line);
        return;
      }
      if (side === "other") {
        const r = classify(arg, "source");
        if (r?.list === "source") { const o = entryOf(others, r.origin); bump(o, kind, f.path, line); }
        return;
      }
      const r = classify(arg, side);
      if (!r) return;
      if (r.left) return leftOut(r.left, String(arg.value).slice(0, 80), f.path, line);
      if (r.hand) return byHand(r.hand, r.value || String(arg.value).slice(0, 80), f.path, line, kind);
      if (r.list === "source") { const e = entryOf(sources, r.origin); bump(e, kind, f.path, line); e.files = true; if (SCRIPTY.has(kind)) e.scripts = true; }
      else if (r.list === "nav") {
        if (r.http) byHand("An http: link: the host is listed, but check the link works on https:", `http://${r.host}`, f.path, line, kind);
        const e = entryOf(nav, r.host); bump(e, kind, f.path, line); e.files = true;
      }
    });
  }
  // Console warnings.
  const consoleHits = parseConsole(consoleText);
  for (const h of consoleHits) {
    const r = classify({ value: h.url, form: "lit", joined: false }, "source");
    if (!r) continue;
    const kind = `console ${h.directive || "warning"} (${h.browser})`;
    if (r.left) { leftOut(r.left, h.url.slice(0, 80), "console", h.line); continue; }
    if (r.hand) { byHand(r.hand, r.value || h.url.slice(0, 80), "console", h.line, kind); continue; }
    const e = entryOf(sources, r.origin); bump(e, kind, "console", h.line); e.console = true;
  }
  // Google Fonts: Shopify says to add both hosts.
  if (sources.has("https://fonts.googleapis.com") && !sources.has("https://fonts.gstatic.com")) {
    const e = entryOf(sources, "https://fonts.gstatic.com"); e.added = "Added because fonts.googleapis.com is used: the font files load from fonts.gstatic.com.";
  }
  // Addresses in code that no load we can read uses.
  for (const [origin, o] of others) if (!sources.has(origin)) byHand("An address in the code that no load we can read uses. If the code loads from it or sends requests to it, add it", origin, o.where[0].file, o.where[0].line, "address in code");
  const scripts = [...sources.values()].filter((e) => e.scripts).map((e) => e.key).sort();
  const src = finish(sources), nv = finish(nav);
  return {
    sources: src, nav: nv, scripts,
    left: [...left.values()].sort((a, b) => b.count - a.count),
    hand: [...hand.values()].sort((a, b) => (a.reason < b.reason ? -1 : a.reason > b.reason ? 1 : a.value < b.value ? -1 : 1)),
    consoleCount: consoleHits.length,
    wildcards: src.length > LIMIT ? suggestWildcards(src.map((e) => e.key), LIMIT) : [],
    limit: LIMIT,
  };
}

function finish(map) {
  return [...map.values()].map((e) => ({
    key: e.key, count: e.count, where: e.where, added: e.added,
    kinds: [...e.kinds.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ kind: k, count: n })),
    from: e.added ? "added" : e.files && e.console ? "both" : e.console ? "console" : "files",
  })).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/**
 * Wildcards that follow Shopify's rule: "start it with `*.`"; "doesn't cover ... itself".
 * Only hosts exactly one label below the wildcard's base are grouped (the docs do not say whether `*.` covers deeper
 * levels). Never over a Shopify domain, a shared domain, a two-part public suffix or a one-label base. Same port only.
 * Returns [{ wildcard, replaces: [origins] }] applied greedily (biggest saving first) until the list fits, or all if it never fits.
 */
export function suggestWildcards(origins, limit = LIMIT) {
  const groups = new Map();
  for (const o of origins) {
    if (o.includes("*")) continue;
    const m = o.match(/^https:\/\/([^/:]+)(:\d+)?$/); if (!m) continue;
    const host = m[1], port = m[2] || "", labels = host.split(".");
    if (labels.length < 3) continue;
    const base = labels.slice(1).join(".");
    if (base.split(".").length < 2 || SUFFIX2.test(base) || SHARED.some((s) => ends(base, s)) || isShopify(base) || isIp(base)) continue;
    const k = `https://*.${base}${port}`;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(o);
  }
  const cands = [...groups.entries()].filter(([, v]) => v.length >= 2).map(([w, v]) => ({ wildcard: w, replaces: v.sort() })).sort((a, b) => b.replaces.length - a.replaces.length || (a.wildcard < b.wildcard ? -1 : 1));
  const picked = []; let size = origins.length;
  for (const c of cands) { if (size <= limit) break; picked.push(c); size -= c.replaces.length - 1; }
  return picked;
}

/** Apply wildcard suggestions to a list of origins. */
export function applyWildcards(origins, wildcards) {
  const gone = new Set(wildcards.flatMap((w) => w.replaces));
  return [...new Set([...origins.filter((o) => !gone.has(o)), ...wildcards.map((w) => w.wildcard)])].sort();
}

const tq = (s) => '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
const tarr = (name, list) => (list.length ? `${name} = [\n${list.map((x) => `  ${tq(x)},`).join("\n")}\n]` : `${name} = []`);

/** The [network_access] block, sorted. opts: { wildcards: bool } to use the suggested wildcards. */
export function toToml(report, opts = {}) {
  let src = report.sources.map((e) => e.key);
  if (opts.wildcards && report.wildcards.length) src = applyWildcards(src, report.wildcards);
  src = [...new Set(src)].sort();
  const nav = [...new Set(report.nav.map((e) => e.key))].sort();
  return `[network_access]\n${tarr("allowed_navigation_hosts", nav)}\n${tarr("allowed_sources", src)}\n`;
}
