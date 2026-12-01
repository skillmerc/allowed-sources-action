// Reads dropped folders, picked files and .zip files in the browser, in chunks, with caps. Nothing is uploaded.
// pick() decides per path; readZip() is a minimal zip reader (stored and deflate) using DecompressionStream.
import { READ_EXT } from "./finder.js";

export const CAPS = { files: 3000, bytes: 30 * 1024 * 1024, fileBytes: 2 * 1024 * 1024 };
const SKIP_DIR = /(^|\/)(node_modules|\.git|\.shopify|dist|build|\.next|\.cache|coverage|\.turbo|\.vercel|out)(\/|$)/;
const SKIP_FILE = /(^|\/)(package(-lock)?\.json|tsconfig[\w.-]*\.json|yarn\.lock|pnpm-lock\.yaml|[\w.-]+\.map|[\w.-]+\.d\.ts)$/i;

/** Is this folder path one the reader never walks into? Shared with the command line. */
export const skipDir = (path) => SKIP_DIR.test(String(path).replace(/\\/g, "/").replace(/\/?$/, "/"));

/** The app's configuration file: shopify.app.toml or shopify.app.<name>.toml. Read for "Check my list", never scanned. */
export const isAppToml = (path) => /(^|\/)shopify\.app(\.[\w-]+)?\.toml$/i.test(String(path).replace(/\\/g, "/")) && !SKIP_DIR.test(String(path).replace(/\\/g, "/"));

/** Why a path is skipped, or "" to read it. Pure, tested. */
export function pick(path, size = 0) {
  const p = String(path).replace(/\\/g, "/");
  if (SKIP_DIR.test(p)) return "folder";
  if (SKIP_FILE.test(p)) return "tooling";
  if (!READ_EXT.test(p)) return "type";
  if (size > CAPS.fileBytes) return "big";
  return "";
}

export function newTally() { return { files: [], bytes: 0, tomls: [], skipped: { folder: 0, tooling: 0, type: 0, big: 0, binary: 0, cap: 0, zip: 0 } }; }

const pause = () => new Promise((r) => setTimeout(r, 0));
const looksBinary = (text) => text.slice(0, 2000).includes("\u0000");

/** Add one file-like object { path, size, text() } to the tally, honouring the caps. */
export async function addFile(t, path, size, getText) {
  if (isAppToml(path) && size <= CAPS.fileBytes) { const text = await getText(); if (!looksBinary(text)) { (t.tomls ||= []).push({ path, text }); return; } }
  const why = pick(path, size);
  if (why) { t.skipped[why]++; return; }
  if (t.files.length >= CAPS.files || t.bytes + size > CAPS.bytes) { t.skipped.cap++; return; }
  const text = await getText();
  if (looksBinary(text)) { t.skipped.binary++; return; }
  t.files.push({ path, text }); t.bytes += size;
  if (t.files.length % 40 === 0) await pause();
}

async function readFileOrZip(t, file, path) {
  if (/\.zip$/i.test(file.name)) return readZip(t, file);
  return addFile(t, path, file.size, () => file.text());
}

/** From an <input type=file> list (webkitRelativePath gives folder paths). */
export async function fromFileList(list) {
  const t = newTally();
  for (const f of Array.from(list || [])) await readFileOrZip(t, f, f.webkitRelativePath || f.name);
  return t;
}

/** From a drop: folders through webkitGetAsEntry, plain files otherwise. */
export async function fromDrop(dataTransfer) {
  const t = newTally();
  const items = Array.from(dataTransfer?.items || []);
  const entries = items.map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
  if (!entries.length) { for (const f of Array.from(dataTransfer?.files || [])) await readFileOrZip(t, f, f.name); return t; }
  const walk = async (entry, prefix) => {
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isFile) {
      const file = await new Promise((res, rej) => entry.file(res, rej)).catch(() => null);
      if (file) await readFileOrZip(t, file, path);
      return;
    }
    if (!entry.isDirectory || SKIP_DIR.test(path + "/")) { if (entry.isDirectory) t.skipped.folder++; return; }
    const reader = entry.createReader();
    for (;;) {
      const batch = await new Promise((res) => reader.readEntries(res, () => res([])));
      if (!batch.length) break;
      for (const e of batch) { if (t.skipped.cap > 0 && t.files.length >= CAPS.files) return; await walk(e, path); }
    }
  };
  for (const e of entries) await walk(e, "");
  return t;
}

/** Minimal zip reader: central directory, stored (0) and deflate (8) entries. */
export async function readZip(t, blob) {
  const buf = new Uint8Array(await blob.arrayBuffer());
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) { t.skipped.zip++; return; }
  const count = dv.getUint16(eocd + 10, true); let p = dv.getUint32(eocd + 16, true);
  const dec = new TextDecoder();
  for (let n = 0; n < count && p + 46 <= buf.length; n++) {
    if (dv.getUint32(p, true) !== 0x02014b50) break;
    const method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true), usize = dv.getUint32(p + 24, true);
    const nlen = dv.getUint16(p + 28, true), xlen = dv.getUint16(p + 30, true), clen = dv.getUint16(p + 32, true), local = dv.getUint32(p + 42, true);
    const name = dec.decode(buf.subarray(p + 46, p + 46 + nlen));
    p += 46 + nlen + xlen + clen;
    if (name.endsWith("/")) continue;
    if (method !== 0 && method !== 8) { t.skipped.zip++; continue; }
    const lnlen = dv.getUint16(local + 26, true), lxlen = dv.getUint16(local + 28, true);
    const data = buf.subarray(local + 30 + lnlen + lxlen, local + 30 + lnlen + lxlen + csize);
    await addFile(t, name, usize, async () => {
      if (method === 0) return dec.decode(data);
      const ds = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
      return new Response(ds).text();
    }).catch(() => { t.skipped.zip++; });
  }
}

/** One plain sentence about what was skipped, or "". */
export function skippedLine(t) {
  const s = t.skipped, parts = [];
  if (s.folder) parts.push(`${s.folder} in node_modules, .git or build folders`);
  if (s.tooling) parts.push(`${s.tooling} tooling files such as package.json`);
  if (s.type) parts.push(`${s.type} of other types (images, fonts, TOML and so on)`);
  if (s.big) parts.push(`${s.big} over 2 MB`);
  if (s.binary) parts.push(`${s.binary} binary`);
  if (s.cap) parts.push(`${s.cap} past the cap of ${CAPS.files} files or 30 MB`);
  if (s.zip) parts.push(`${s.zip} zip entries that could not be read`);
  return parts.length ? `Skipped: ${parts.join(", ")}.` : "";
}
