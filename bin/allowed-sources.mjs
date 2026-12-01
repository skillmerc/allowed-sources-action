#!/usr/bin/env node
// Allowed Sources Finder, command line. Made by SKILLMERC. Not made or endorsed by Shopify.
// Reads an app's extension files on this machine and prints the outside hosts they use, the check-by-hand list and
// the [network_access] block. With a shopify.app.toml it also compares that list with what the files show.
// Same finder, reader rules and caps as the web page (src/finder.js, src/reader.js, src/compare.js).
// It makes no network request of any kind. Node 18 or later, no dependencies.
//   allowed-sources <folder> [--toml <path>] [--check] [--json] [--console <file>]
// Exit codes: 0 done (with --check: nothing missing), 1 with --check: something is missing from the declared list,
// 2 a usage or read error.
import fs from "node:fs";
import path from "node:path";
import { scan, toToml, LIMIT, DOCS } from "../src/finder.js";
import { skipDir, isAppToml, newTally, addFile, skippedLine, CAPS } from "../src/reader.js";
import { parseNetworkAccess, compare, mergedToml, missingCount, NOT_PROOF, NOT_COMPLETE } from "../src/compare.js";

export const USAGE = `Usage: allowed-sources <folder> [--toml <path>] [--check] [--json] [--console <file>]

  <folder>          your app folder or its extensions folder
  --toml <path>     your shopify.app.toml (found on its own in or above the folder when left out)
  --check           exit 1 when anything found is missing from the declared list, 0 when nothing is
  --json            print one JSON object
  --console <file>  a text file of Content Security Policy warnings copied from the browser console

Files are read on this machine. Nothing is sent anywhere.`;
export const LIMITS = "What a file scan cannot see: hosts that third-party scripts load at run time, app proxy pages rendered by your server, the app home, and code that is not in the folder. " + NOT_COMPLETE;

class UsageError extends Error {}

export function parseArgs(argv) {
  const o = { folder: "", toml: "", check: false, json: false, console: "", help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") o.help = true;
    else if (a === "--check") o.check = true;
    else if (a === "--json") o.json = true;
    else if (a === "--toml" || a === "--console") { const v = argv[++i]; if (!v || v.startsWith("--")) throw new UsageError(`${a} needs a file path.`); o[a.slice(2)] = v; }
    else if (a.startsWith("--toml=")) o.toml = a.slice(7);
    else if (a.startsWith("--console=")) o.console = a.slice(10);
    else if (a.startsWith("-")) throw new UsageError(`Unknown option ${a}.`);
    else if (!o.folder) o.folder = a;
    else throw new UsageError(`Only one folder can be read at a time; got ${o.folder} and ${a}.`);
  }
  if (!o.help && !o.folder) throw new UsageError("Name the folder to read.");
  return o;
}

/** Walk a folder with the web page's skip rules and caps. Returns the reader's tally. */
export async function readFolder(root) {
  const t = newTally();
  const walk = async (abs, rel) => {
    let entries;
    try { entries = fs.readdirSync(abs, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const e of entries) {
      if (t.files.length >= CAPS.files) { t.skipped.cap++; continue; }
      const r = rel ? `${rel}/${e.name}` : e.name, p = path.join(abs, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (skipDir(r)) { t.skipped.folder++; continue; } await walk(p, r); continue; }
      if (!e.isFile()) continue;
      let size = 0; try { size = fs.statSync(p).size; } catch { continue; }
      await addFile(t, r, size, async () => fs.readFileSync(p, "utf8"));
    }
  };
  await walk(root, "");
  return t;
}

/** shopify.app.toml in the folder (shallowest first), else in a folder above it, stopping at a repository root. */
export function findToml(root, tally) {
  const inside = (tally.tomls || []).slice().sort((a, b) => a.path.split("/").length - b.path.split("/").length || (a.path < b.path ? -1 : 1));
  const plain = inside.find((x) => /(^|\/)shopify\.app\.toml$/i.test(x.path)) || inside[0];
  if (plain) return { path: path.join(root, plain.path), text: plain.text, others: inside.length - 1 };
  let dir = path.dirname(path.resolve(root));
  for (;;) {
    const p = path.join(dir, "shopify.app.toml");
    if (fs.existsSync(p) && fs.statSync(p).isFile()) return { path: p, text: fs.readFileSync(p, "utf8"), others: 0 };
    if (fs.existsSync(path.join(dir, ".git"))) return null;
    const up = path.dirname(dir); if (up === dir) return null; dir = up;
  }
}

const whereText = (where, count) => where.slice(0, 3).map((w) => (w.file === "console" ? `console line ${w.line}` : `${w.file}:${w.line}`)).join(", ") + (count > 3 ? `, and ${count - 3} more` : "");

export async function run(argv, out = (s) => process.stdout.write(s + "\n"), err = (s) => process.stderr.write(s + "\n")) {
  let o;
  try { o = parseArgs(argv); } catch (e) { if (e instanceof UsageError) { err(`Not run: ${e.message}\n\n${USAGE}`); return 2; } throw e; }
  if (o.help) { out(USAGE); return 0; }
  const root = path.resolve(o.folder);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) { err(`Not run: ${o.folder} is not a folder.`); return 2; }
  let consoleText = "";
  if (o.console) { try { consoleText = fs.readFileSync(o.console, "utf8"); } catch { err(`Not run: could not read the console file ${o.console}.`); return 2; } }
  const tally = await readFolder(root);
  let tomlFile = null;
  if (o.toml) { try { tomlFile = { path: path.resolve(o.toml), text: fs.readFileSync(o.toml, "utf8"), others: 0 }; } catch { err(`Not run: could not read ${o.toml}.`); return 2; } }
  else tomlFile = findToml(root, tally);
  if (o.check && !tomlFile) { err("Not checked: no shopify.app.toml was found in or above the folder. Name it with --toml <path>."); return 2; }
  if (!tally.files.length && !consoleText.trim()) { err(`Not run: no readable files in ${o.folder}. ${skippedLine(tally)}`.trim()); return 2; }
  const report = scan(tally.files, consoleText);
  const declared = tomlFile ? parseNetworkAccess(tomlFile.text) : null;
  const cmp = declared ? compare(report, declared) : null;
  const missing = cmp ? missingCount(cmp) : 0;
  const code = o.check && missing ? 1 : 0;
  const block = toToml(report);

  if (o.json) {
    const ent = (e) => ({ host: e.key, from: e.from, uses: e.count, where: e.where, note: e.added || undefined });
    out(JSON.stringify({
      tool: "allowed-sources", made_by: "SKILLMERC", folder: o.folder, files_read: tally.files.length, skipped: tally.skipped,
      console_warnings: report.consoleCount, limit: LIMIT,
      allowed_sources: report.sources.map(ent), allowed_navigation_hosts: report.nav.map(ent),
      check_by_hand: report.hand.map((h) => ({ value: h.value, reason: h.reason, kind: h.kind, where: h.where })),
      outside_scripts: report.scripts, suggested_wildcards: report.wildcards,
      block, toml: tomlFile ? tomlFile.path : null, declared, comparison: cmp,
      merged_block: cmp && declared.found ? mergedToml(declared, cmp) : null, missing, exit_code: code, limits: LIMITS,
    }, null, 2));
    return code;
  }

  const L = [];
  L.push(`Allowed Sources Finder: read ${tally.files.length} ${tally.files.length === 1 ? "file" : "files"} in ${o.folder}.` + (report.consoleCount ? ` Read ${report.consoleCount} console warnings.` : "") + (skippedLine(tally) ? " " + skippedLine(tally) : ""));
  for (const [name, list] of [["allowed_sources", report.sources], ["allowed_navigation_hosts", report.nav]]) {
    L.push("", `${name}: ${list.length} of ${LIMIT}${list.length > LIMIT ? " (over the safe limit)" : ""}`);
    if (!list.length) L.push("  none found");
    for (const e of list) L.push(`  ${e.key}`, `      ${e.added || whereText(e.where, e.count)}`);
  }
  L.push("", `Check by hand: ${report.hand.length}`);
  for (const h of report.hand) L.push(`  ${h.value}`, `      ${h.reason}.`, `      ${whereText(h.where, h.count)}`);
  if (report.scripts.length) L.push("", `Outside scripts: ${report.scripts.join(", ")}. A script can load more hosts at run time that a file scan cannot see.`);
  if (cmp) {
    L.push("", `Compared with your list in ${path.relative(process.cwd(), tomlFile.path) || tomlFile.path}` + (tomlFile.others > 0 ? ` (${tomlFile.others} more shopify.app.*.toml not used; name one with --toml)` : ""));
    if (!declared.found) L.push("  No [network_access] table was found, so nothing is declared yet.");
    for (const k of cmp.not_declared) if (declared.found) L.push(`  ${k} is not in the table, so it counts as not declared.`);
    const both = (part) => [...cmp.sources[part].map((x) => ["allowed_sources", x]), ...cmp.nav[part].map((x) => ["allowed_navigation_hosts", x])];
    const section = (title, part, extra) => {
      const items = both(part); L.push("", `  ${title}: ${items.length}`);
      for (const [k, x] of items) { L.push(`    ${k}  ${x.key}`); const more = extra(x); if (more) L.push(`        ${more}`); }
    };
    section("Missing from your list", "missing", (x) => [x.where.length ? whereText(x.where, x.where.length) : "", x.note].filter(Boolean).join(". "));
    section("Already declared", "declared_and_found", () => "");
    section("Declared but not seen in these files", "declared_not_found", () => "");
    if (both("declared_not_found").length) L.push(`    ${NOT_PROOF}`);
    section("Covered by a wildcard", "covered_by_wildcard", (x) => `by ${x.wildcard}`);
    if (cmp.problems.length) { L.push("", `  Format problems in your list: ${cmp.problems.length}`); for (const p of cmp.problems) L.push(`    ${p}`); }
    for (const [k, n] of [["allowed_sources", "sources"], ["allowed_navigation_hosts", "nav"]]) if (cmp[n].counts.over) L.push(`  With what is missing added, ${k} has ${cmp[n].counts.after} entries; the safe limit is ${LIMIT}.`);
    if (declared.found) L.push("", "Your list plus what is missing:" + (cmp.problems.length ? " (fix the format problems above first: an entry this check could not read is not in it)" : ""), "", mergedToml(declared, cmp).trimEnd());
    else if (cmp.problems.length) L.push("", "Your list could not be read (see the format problems above), so no merged block is printed.");
    L.push("", "A fresh block from these files:");
  } else L.push("", "The [network_access] block for shopify.app.toml:");
  L.push("", block.trimEnd(), "", LIMITS, `Shopify's guide: ${DOCS.declare}`, "Made by SKILLMERC. Not made or endorsed by Shopify.");
  if (o.check) L.push("", missing ? `Check: ${missing} ${missing === 1 ? "entry" : "entries"} found in these files ${missing === 1 ? "is" : "are"} missing from your list. Exit 1.` : "Check: nothing found in these files is missing from your list. Exit 0. This does not prove the list is complete.");
  out(L.join("\n"));
  return code;
}

const self = process.argv[1] && fs.realpathSync(process.argv[1]);
const here = new URL(import.meta.url).pathname;
if (self && decodeURIComponent(here) === self) {
  run(process.argv.slice(2)).then((c) => { process.exitCode = c; }, (e) => { process.stderr.write(`Not run: ${String(e && e.message || e)}\n`); process.exitCode = 2; });
}
