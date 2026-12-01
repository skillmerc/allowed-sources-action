// Check my list: compares the hosts the finder found with the [network_access] block a developer already has.
// Pure module: no DOM, no network. Works in the browser and in Node.
// parseNetworkAccess(tomlText) -> declared; compare(report, declared) -> comparison; mergedToml(declared, comparison) -> text.
// This is NOT a TOML parser. It reads only the [network_access] table and its two arrays of strings, so the tool needs
// no TOML dependency. Anything it cannot read goes into `problems`; nothing is dropped silently.
// Format rules are the ones the finder applies, from Shopify's pages (read 29 Nov 2026):
//   shopify.dev/docs/apps/build/cli-for-apps/app-configuration#network_access
//   shopify.dev/docs/apps/build/security/storefront/declare-network-access
import { LIMIT, QUOTES, isShopify, isShared, isIp, isLocal, SUFFIX2 } from "./finder.js";

export const KEYS = ["allowed_sources", "allowed_navigation_hosts"];

export const NOT_PROOF = "This is not proof it is unused. A file scan cannot see hosts that third-party scripts load at run time, app proxy pages rendered by your server, or the app home.";
export const NOT_COMPLETE = "A file scan cannot prove a list is complete. Test on a dev store with the Network access testing preview.";
export const DEEPER = "A declared wildcard sits above this host, but more than one level up. Shopify's pages do not say whether `*.` covers more than one level, so it is listed as missing.";

const HEADER = /^[ \t]*\[[ \t]*network_access[ \t]*\][ \t]*(#.*)?$/m;
const ANY_HEADER = /^[ \t]*\[/;

/** Problems with one allowed_sources entry, by Shopify's format rules. Returns "" when none. */
export function sourceProblem(v) {
  if (typeof v !== "string") return "Not a quoted string.";
  if (v !== v.trim()) return "Has spaces around it. " + QUOTES.origin.replace(/`/g, "");
  if (v !== v.toLowerCase()) return "Has capital letters. " + QUOTES.origin.replace(/`/g, "");
  const m = v.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/);
  if (!m) return "Not an origin with a scheme such as https://. " + QUOTES.origin.replace(/`/g, "");
  if (m[1] !== "https") return `Uses ${m[1]}: instead of https:. ` + QUOTES.origin.replace(/`/g, "");
  if (m[3]) return m[3] === "/" ? "Has a trailing slash. " + QUOTES.origin.replace(/`/g, "") : "Has a path. " + QUOTES.origin.replace(/`/g, "");
  const hm = m[2].match(/^(\*\.)?([a-z0-9.-]+)(?::(\d+))?$/);
  if (!hm) return "The host part is not a plain host name. " + QUOTES.origin.replace(/`/g, "") + " " + QUOTES.wildcard.replace(/`/g, "");
  const host = hm[2];
  if (hm[3] === "443") return "Uses the default port 443. " + QUOTES.origin.replace(/`/g, "");
  if (isIp(host) || isLocal(host)) return "An IP address or localhost. " + QUOTES.shared.replace(/`/g, "");
  if (isShopify(host)) return "A Shopify domain. " + QUOTES.shared.replace(/`/g, "");
  if (isShared(host) || (hm[1] && (host.split(".").length < 2 || SUFFIX2.test(host)))) return "A domain many owners share, or a wildcard over one. " + QUOTES.shared.replace(/`/g, "");
  if (!host.includes(".")) return "A host name with no dot. " + QUOTES.origin.replace(/`/g, "");
  return "";
}

/** Problems with one allowed_navigation_hosts entry. Returns "" when none. */
export function navProblem(v) {
  if (typeof v !== "string") return "Not a quoted string.";
  const rule = " " + QUOTES.navHost.replace(/`/g, "");
  if (v !== v.trim()) return "Has spaces around it." + rule;
  if (v !== v.toLowerCase()) return "Has capital letters." + rule;
  if (/^[a-z][a-z0-9+.-]*:/.test(v) || v.startsWith("//")) return "Has a scheme such as https://." + rule;
  if (v.includes("*")) return "Has a wildcard." + rule;
  if (/[/?#]/.test(v)) return "Has a path." + rule;
  if (/:\d*$/.test(v)) return "Has a port." + rule;
  if (!/^[a-z0-9.-]+$/.test(v) || !v.includes(".")) return "Not a plain host name." + rule;
  if (isIp(v) || isLocal(v) || isShopify(v) || isShared(v)) return "Not allowed. " + QUOTES.navBad.replace(/`/g, "");
  return "";
}

/**
 * Read the [network_access] table out of a shopify.app.toml text, or out of a pasted block alone.
 * Returns { found, allowed_sources, allowed_navigation_hosts, declared: { allowed_sources, allowed_navigation_hosts }, problems }.
 * found: a [network_access] header (or, in a pasted block with no header, one of the two keys) was found.
 * declared.<key>: the key is present. A missing key means "not declared"; `key = []` means "declared empty". The arrays
 * are [] in both cases, so read `declared` to tell them apart.
 */
export function parseNetworkAccess(tomlText) {
  const src = String(tomlText ?? "").replace(/\r\n?/g, "\n");
  const out = { found: false, allowed_sources: [], allowed_navigation_hosts: [], declared: { allowed_sources: false, allowed_navigation_hosts: false }, problems: [] };
  const lineAt = (pos) => src.slice(0, pos).split("\n").length;
  let i, headerless = false;
  const h = src.match(HEADER);
  if (h) { out.found = true; i = h.index + h[0].length; }
  else if (/^[ \t]*(allowed_sources|allowed_navigation_hosts)[ \t]*=/m.test(src) && !/^[ \t]*\[[^\]\n]+\][ \t]*(#.*)?$/m.test(src)) {
    out.found = true; headerless = true; i = 0;
    out.problems.push("No [network_access] header: the keys were read as if they sat under it. Put the header line above them in shopify.app.toml.");
  } else {
    if (/network_access\s*[.=]/.test(src)) out.problems.push("network_access is written in a form this check does not read (a dotted key or an inline table). Write it as a [network_access] table to check it here.");
    else if (/^[ \t]*["']?(allowed_sources|allowed_navigation_hosts)["']?[ \t]*=/m.test(src)) out.problems.push("allowed_sources or allowed_navigation_hosts is in this text but not under a [network_access] header line, so it was not read. Put the keys under [network_access] in shopify.app.toml.");
    return out;
  }
  if (h && src.slice(i).match(HEADER)) out.problems.push(`A second [network_access] header at line ${lineAt(i + src.slice(i).search(HEADER))}: only the first was read. TOML does not allow the same table twice.`);
  const n = src.length;
  const skipWs = () => { for (;;) { while (i < n && /[ \t\n]/.test(src[i])) i++; if (src[i] === "#") { while (i < n && src[i] !== "\n") i++; continue; } return; } };
  const restOfLine = () => { const e = src.indexOf("\n", i); const end = e < 0 ? n : e; const s = src.slice(i, end); i = end; return s; };
  // One TOML string at i: basic "..." with escapes, or literal '...'. Returns { value } or { error }.
  const readStr = () => {
    const q = src[i];
    if (src.startsWith(q.repeat(3), i)) return { error: "multi-line strings are not read here" };
    let j = i + 1, s = "";
    while (j < n && src[j] !== q) {
      if (src[j] === "\n") return { error: "a string is not closed on its line" };
      if (q === '"' && src[j] === "\\") {
        const c = src[j + 1], map = { '"': '"', "\\": "\\", n: "\n", t: "\t", "/": "/" };
        if (c in map) { s += map[c]; j += 2; continue; }
        const u = c === "u" ? src.slice(j + 2, j + 6) : c === "U" ? src.slice(j + 2, j + 10) : "";
        if (u && /^[0-9a-fA-F]+$/.test(u) && (u.length === 4 || u.length === 8)) { s += String.fromCodePoint(parseInt(u, 16)); j += 2 + u.length; continue; }
        return { error: `an escape \\${c} this check does not read` };
      }
      s += src[j++];
    }
    if (j >= n) return { error: "a string is not closed" };
    i = j + 1; return { value: s };
  };
  // Skip any value (for keys we do not read), balancing brackets and strings.
  const skipValue = () => {
    let depth = 0;
    while (i < n) {
      const c = src[i];
      if (c === '"' || c === "'") { const r = readStr(); if (r.error) { restOfLine(); return; } continue; }
      if (c === "#") { while (i < n && src[i] !== "\n") i++; continue; }
      if (c === "[" || c === "{") depth++;
      else if (c === "]" || c === "}") depth--;
      else if (c === "\n" && depth <= 0) return;
      i++;
    }
  };
  for (;;) {
    skipWs();
    if (i >= n) break;
    const lineStart = src.lastIndexOf("\n", i - 1) + 1;
    if (src[i] === "[" && ANY_HEADER.test(src.slice(lineStart, i + 1))) break; // next table
    const line = lineAt(i);
    const km = src.slice(i).match(/^(?:([A-Za-z0-9_-]+)|"([^"\n]*)"|'([^'\n]*)')[ \t]*=[ \t]*/);
    if (!km) { const bad = restOfLine().trim(); out.problems.push(`Line ${line}: could not read "${bad.slice(0, 60)}".`); continue; }
    const key = km[1] ?? km[2] ?? km[3];
    i += km[0].length;
    if (!KEYS.includes(key)) { skipValue(); continue; }
    if (out.declared[key]) { out.problems.push(`Line ${line}: ${key} is set twice. TOML does not allow that; only the first was read.`); skipValue(); continue; }
    if (src[i] !== "[") { const v = restOfLine().trim(); out.problems.push(`Line ${line}: ${key} must be a list in square brackets, such as ${key} = []. Found: ${v.slice(0, 60)}`); continue; }
    i++;
    out.declared[key] = true;
    const list = out[key];
    let closed = false;
    for (;;) {
      skipWs();
      if (i >= n) break;
      if (src[i] === "]") { i++; closed = true; break; }
      if (src[i] === ",") { out.problems.push(`Line ${lineAt(i)}: an extra comma in ${key}.`); i++; continue; }
      if (src[i] === '"' || src[i] === "'") {
        const at = lineAt(i), r = readStr();
        if (r.error) { out.problems.push(`Line ${at}: ${key}: ${r.error}.`); restOfLine(); continue; }
        list.push(r.value);
        skipWs();
        if (src[i] === ",") i++;
        else if (src[i] !== "]") { out.problems.push(`Line ${lineAt(i)}: a comma is missing after "${r.value.slice(0, 60)}" in ${key}.`); }
        continue;
      }
      const ls = src.lastIndexOf("\n", i - 1) + 1, head = src.slice(ls, i).trim() === "";
      if (head && (/^\[[^\]\n]*\][ \t]*(#.*)?(\n|$)/.test(src.slice(i)) || /^[A-Za-z0-9_-]+[ \t]*=/.test(src.slice(i)))) break; // the list was never closed
      const at = lineAt(i), bm = src.slice(i).match(/^[^,\]\n]*/), bad = bm[0].trim(); i += Math.max(1, bm[0].length); if (src[i] === ",") i++;
      out.problems.push(`Line ${at}: ${key} holds something that is not a quoted string: ${bad.slice(0, 60)}`);
    }
    if (!closed) { out.problems.push(`Line ${line}: ${key} is not closed with ].`); continue; }
    const tail = src.slice(i).match(/^[ \t]*(#[^\n]*)?(?=\n|$)/);
    if (tail) i += tail[0].length; else { const junk = restOfLine().trim(); if (junk) out.problems.push(`Line ${lineAt(i)}: text after the ${key} list: ${junk.slice(0, 60)}`); }
  }
  for (const key of KEYS) {
    const check = key === "allowed_sources" ? sourceProblem : navProblem, seen = new Set();
    for (const v of out[key]) {
      if (seen.has(v)) out.problems.push(`${key}: "${v}" is listed twice.`);
      seen.add(v);
      const p = check(v);
      if (p) out.problems.push(`${key}: "${v}": ${p}`);
    }
    if (out[key].length > LIMIT) out.problems.push(`${key} has ${out[key].length} entries; the safe limit is ${LIMIT}.`);
  }
  if (headerless) out.headerless = true;
  return out;
}

const parts = (origin) => { const m = String(origin).match(/^https:\/\/(\*\.)?([^/:]+)(:\d+)?$/); return m ? { wild: !!m[1], host: m[2], port: m[3] || "" } : null; };

/**
 * Does a declared wildcard cover a found origin? Shopify: "start it with `*.`"; "The wildcard doesn't cover ... itself".
 * Returns "yes", "deeper" (more than one level below; Shopify's pages do not say) or "no". Same rule as the finder's
 * suggestWildcards, which only groups hosts exactly one label below the wildcard's base.
 */
export function wildcardCovers(wildcard, origin) {
  const w = parts(wildcard), o = parts(origin);
  if (!w || !w.wild || !o || o.wild || w.port !== o.port) return "no";
  if (o.host === w.host || !o.host.endsWith("." + w.host)) return "no";
  const extra = o.host.slice(0, -(w.host.length + 1));
  return extra.includes(".") ? "deeper" : "yes";
}

function side(found, declaredList, isSources) {
  const exact = new Set(declaredList);
  const wilds = isSources ? declaredList.filter((d) => d.startsWith("https://*.")) : [];
  const missing = [], declared_and_found = [], covered_by_wildcard = [], usedWild = new Set();
  for (const e of found) {
    const where = (e.where || []).map((w) => ({ file: w.file, line: w.line }));
    if (exact.has(e.key)) { declared_and_found.push({ key: e.key, where }); continue; }
    let w = null, deeper = null;
    for (const d of wilds) { const r = wildcardCovers(d, e.key); if (r === "yes") { w = d; break; } if (r === "deeper" && !deeper) deeper = d; }
    if (w) { covered_by_wildcard.push({ key: e.key, wildcard: w, where }); usedWild.add(w); continue; }
    missing.push({ key: e.key, where, from: e.from || "files", note: e.added || (deeper ? DEEPER.replace("`*.`", deeper) : "") });
  }
  const foundKeys = new Set(found.map((e) => e.key));
  const declared_not_found = declaredList.filter((d, i) => declaredList.indexOf(d) === i && !foundKeys.has(d) && !usedWild.has(d)).map((key) => ({ key, note: NOT_PROOF }));
  const sortKey = (a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
  missing.sort(sortKey);
  const after = declaredList.filter((d, i) => declaredList.indexOf(d) === i).length + missing.length;
  return { missing, declared_and_found, declared_not_found, covered_by_wildcard,
    counts: { declared: declaredList.length, found: found.length, missing: missing.length, after, limit: LIMIT, over: after > LIMIT } };
}

/**
 * report: the finder's scan() result. declared: parseNetworkAccess() result.
 * Returns { sources, nav, check_by_hand, not_declared, problems, limit, note }.
 */
export function compare(report, declared) {
  const d = declared || parseNetworkAccess("");
  const notDeclared = KEYS.filter((k) => !d.declared?.[k]);
  return {
    sources: side(report.sources || [], d.allowed_sources || [], true),
    nav: side(report.nav || [], d.allowed_navigation_hosts || [], false),
    check_by_hand: report.hand || [],
    found_table: !!d.found,
    not_declared: notDeclared,
    problems: d.problems || [],
    limit: LIMIT,
    note: NOT_COMPLETE,
  };
}

/** Total missing entries across both lists. */
export const missingCount = (c) => c.sources.missing.length + c.nav.missing.length;

const tq = (s) => '"' + String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
const tarr = (name, list) => (list.length ? `${name} = [\n${list.map((x) => `  ${tq(x)},`).join("\n")}\n]` : `${name} = []`);

/** "Your list plus what is missing": the developer's entries in their own order, then the missing ones, sorted. */
export function mergedToml(declared, c) {
  const keep = (list) => list.filter((x, i) => list.indexOf(x) === i);
  const nav = [...keep(declared.allowed_navigation_hosts || []), ...c.nav.missing.map((m) => m.key)];
  const src = [...keep(declared.allowed_sources || []), ...c.sources.missing.map((m) => m.key)];
  return `[network_access]\n${tarr("allowed_navigation_hosts", nav)}\n${tarr("allowed_sources", src)}\n`;
}
