// The full-data export for moving host (docs/HOSTING_MOVE.md), run in the host owner's browser.
// It writes, as one .tar, the folder `commonveil-server import-base44` reads:
//
//   <Entity>.json   every record of one entity, as Base44 returns them
//   files.json      { "<file uri>": "<sha256 hex of its bytes>" }
//   files/<sha256>  each file's bytes (already end-to-end encrypted)
//   manifest.json   { "<Entity>": { "count": n, "hash": "<hex>" } }
//
// The hash must match the import's (rust/commonveil-server/src/import_base44.rs): each record as
// canonical JSON (keys sorted, no spaces), file references replaced by `sha256:<hex>`, one line per
// record in id order, SHA-256 over the lines joined by "\n".

/** Record fields that hold a file reference, by entity (the same list as the import). */
export const FILE_FIELDS = Object.freeze({ Attachment: "file_uri" });

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const encoder = new TextEncoder();

export async function sha256Hex(bytes) {
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}

/** Canonical JSON: object keys sorted by UTF-16 code units (JavaScript's default sort), no spaces. */
export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
  }
  return JSON.stringify(v);
}

// Ids compared byte by byte, as the import (Rust) sorts them.
const byBytes = (a, b) => {
  const x = encoder.encode(a), y = encoder.encode(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
};

/** One entity's hash. fileHash(uri) gives the hex SHA-256 of a referenced file, or undefined. */
export async function entityHash(entity, records, fileHash) {
  const field = FILE_FIELDS[entity];
  const lines = records.map((r) => {
    let row = r;
    if (field && typeof r[field] === "string") {
      const h = fileHash(r[field]);
      if (h) row = { ...r, [field]: `sha256:${h}` };
    }
    return [String(r.id ?? ""), canonical(row)];
  });
  lines.sort((a, b) => byBytes(a[0], b[0]));
  return sha256Hex(encoder.encode(lines.map((l) => l[1]).join("\n")));
}

/** A plain ustar archive of { name, bytes } entries (names under 100 bytes). */
export function tar(entries) {
  const blocks = [];
  const field = (buf, offset, length, text) => buf.set(encoder.encode(text).slice(0, length), offset);
  const octal = (n, length) => n.toString(8).padStart(length - 1, "0") + "\0";
  for (const { name, bytes } of entries) {
    const h = new Uint8Array(512);
    field(h, 0, 100, name);
    field(h, 100, 8, octal(0o644, 8));
    field(h, 108, 8, octal(0, 8));
    field(h, 116, 8, octal(0, 8));
    field(h, 124, 12, octal(bytes.length, 12));
    field(h, 136, 12, octal(Math.floor(Date.now() / 1000), 12));
    h.fill(32, 148, 156);
    h[156] = "0".charCodeAt(0);
    field(h, 257, 6, "ustar\0");
    field(h, 263, 2, "00");
    const sum = h.reduce((a, b) => a + b, 0);
    field(h, 148, 8, sum.toString(8).padStart(6, "0") + "\0 ");
    blocks.push(h, bytes);
    const pad = (512 - (bytes.length % 512)) % 512;
    if (pad) blocks.push(new Uint8Array(pad));
  }
  blocks.push(new Uint8Array(1024));
  return new Blob(blocks, { type: "application/x-tar" });
}

/**
 * Page through every entity with the owner-only export actions and build the archive.
 * call(action, body) is callFn("admin", ...); fetchFile(url) gives a file's bytes;
 * progress(text) reports where it's got to.
 */
export async function buildExport(call, fetchFile, progress = () => {}) {
  const { entities } = await call("site_export_list", {});
  const entries = [];
  const fileHashes = {};
  const manifest = {};
  for (const entity of entities) {
    const records = [];
    for (let skip = 0; skip !== null; ) {
      const page = await call("site_export_page", { entity, skip });
      records.push(...page.records);
      for (const [uri, url] of Object.entries(page.files || {})) {
        if (fileHashes[uri]) continue;
        const bytes = new Uint8Array(await fetchFile(url));
        const h = await sha256Hex(bytes);
        fileHashes[uri] = h;
        if (!entries.some((e) => e.name === `files/${h}`)) entries.push({ name: `files/${h}`, bytes });
      }
      skip = page.next;
      progress(`${entity}: ${records.length} records`);
    }
    manifest[entity] = { count: records.length, hash: await entityHash(entity, records, (uri) => fileHashes[uri]) };
    entries.push({ name: `${entity}.json`, bytes: encoder.encode(JSON.stringify(records)) });
  }
  entries.push({ name: "files.json", bytes: encoder.encode(JSON.stringify(fileHashes)) });
  entries.push({ name: "manifest.json", bytes: encoder.encode(JSON.stringify(manifest, null, 2)) });
  return { archive: tar(entries), manifest };
}
