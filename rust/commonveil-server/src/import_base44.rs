//! Copying a Base44-hosted site's records into a new self-hosted site
//! (`commonveil-server import-base44 <folder>`, docs/HOSTING_MOVE.md step 1).
//!
//! The folder is what the export writes (src/lib/hostingExport.js, from the site owner's admin page):
//!
//!   <Entity>.json     every record of one entity, as Base44 returns them (a JSON array)
//!   files.json        { "<file uri as stored in a record>": "<sha256 hex of its bytes>" }
//!   files/<sha256>    each file's bytes (already end-to-end encrypted parts)
//!   manifest.json     { "<Entity>": { "count": n, "hash": "<hex>" } }, from the export
//!
//! The import refuses a site that already has accounts, so it can't merge into live data. It keeps
//! each record's id and dates, keeps only the fields the entity's schema has (plus Base44's
//! standard ones) and reports anything it left out, stores each file again here and points the
//! record at the new copy, and checks every count and hash against the export's manifest.
//!
//! The hash (the same in the export script): each record as canonical JSON (object keys sorted,
//! no spaces), with every file reference replaced by `sha256:<hex>` of the file's bytes; one line
//! per record, in id order; SHA-256 over the lines joined by "\n", as hex. File addresses never
//! enter it, so a correct copy gives the same value on both sides.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::file_store::FileStore;
use crate::store::Store;

/// Fields every Base44 record has, beside its schema's.
const STANDARD_FIELDS: [&str; 5] = [
    "id",
    "created_date",
    "updated_date",
    "created_by",
    "created_by_id",
];

/// Fields Base44 adds to every User record itself, so the User schema doesn't list them.
const BUILT_IN_USER_FIELDS: [&str; 2] = ["email", "full_name"];

/// Record fields that hold a file reference, by entity.
const FILE_FIELDS: [(&str, &str); 1] = [("Attachment", "file_uri")];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Canonical JSON: object keys sorted (by UTF-16 code units, as JavaScript sorts them), no
/// spaces. Whole numbers print without a fraction, as JavaScript prints them.
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", Value::String(k.clone()), canonical(&m[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() && f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 => {
                format!("{}", f as i64)
            }
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

/// The hash of one entity's records, with file references given as `sha256:<hex>`.
/// `file_hash` maps a record's file reference to the hex SHA-256 of the file's bytes.
pub fn entity_hash(
    entity: &str,
    records: &[Value],
    file_hash: &dyn Fn(&str) -> Option<String>,
) -> String {
    let mut lines: Vec<(String, String)> = records
        .iter()
        .map(|r| {
            let mut r = r.clone();
            for (e, field) in FILE_FIELDS {
                if e == entity {
                    if let Some(uri) = r[field].as_str().map(str::to_string) {
                        if let Some(h) = file_hash(&uri) {
                            r[field] = json!(format!("sha256:{h}"));
                        }
                    }
                }
            }
            (r["id"].as_str().unwrap_or("").to_string(), canonical(&r))
        })
        .collect();
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    let joined = lines
        .into_iter()
        .map(|(_, l)| l)
        .collect::<Vec<_>>()
        .join("\n");
    hex(&Sha256::digest(joined.as_bytes()))
}

#[derive(Debug, Default)]
pub struct Report {
    /// Entity → records stored.
    pub counts: BTreeMap<String, usize>,
    /// Entity → fields found in the export that the schema doesn't have, so weren't kept.
    pub dropped: BTreeMap<String, BTreeSet<String>>,
    /// Files stored here.
    pub files: usize,
    /// Export files for entities this server has no schema for (not imported).
    pub unknown: Vec<String>,
}

/// The hex SHA-256 of a file, read a piece at a time.
fn hash_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let hash = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let mut f =
        std::fs::File::open(path).map_err(|e| format!("The file {hash} is missing: {e}"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("Couldn't read the file {hash}: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{} isn't valid JSON: {e}", path.display()))
}

/// Copy everything in `dir` into `store` and `files`. Checks first, writes after: if any count or
/// hash disagrees with the export's manifest, or a file is missing or altered, nothing is written;
/// and the records are written in one transaction.
pub fn run(store: &Store, files: &FileStore, dir: &Path) -> Result<Report, String> {
    let has_accounts = store
        .filter("CvAccount", &json!({}), None, Some(1.0), None)
        .map_err(|e| e.message)?;
    if !has_accounts.is_empty() {
        return Err("This site already has accounts. The import only runs on a new, empty site, so it can't mix with live data.".into());
    }
    let manifest = read_json(&dir.join("manifest.json"))?;
    let file_map: BTreeMap<String, String> = match dir.join("files.json").exists() {
        true => serde_json::from_value(read_json(&dir.join("files.json"))?)
            .map_err(|e| format!("files.json: {e}"))?,
        false => BTreeMap::new(),
    };

    // Every file is read and checked before anything is written.
    // Every file is checked before anything is written, a piece at a time so a large export
    // doesn't have to fit in memory; each is read and checked again as it's stored.
    let mut file_hashes: BTreeSet<String> = BTreeSet::new();
    for hash in file_map.values() {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("files.json has a bad hash: {hash}"));
        }
        if file_hashes.contains(hash) {
            continue;
        }
        if hash_file(&dir.join("files").join(hash))? != *hash {
            return Err(format!(
                "The file {hash} doesn't match its hash: it changed after the export."
            ));
        }
        file_hashes.insert(hash.clone());
    }
    let file_hash = |uri: &str| file_map.get(uri).cloned();

    // Read, check against the manifest and trim every entity first.
    let mut report = Report::default();
    let mut prepared: Vec<(String, Vec<Value>)> = Vec::new();
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(|e| format!("Couldn't read {}: {e}", dir.display()))?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".json") && n != "manifest.json" && n != "files.json")
        .map(|n| n.trim_end_matches(".json").to_string())
        .collect();
    names.sort();
    for entity in names {
        let records = match read_json(&dir.join(format!("{entity}.json")))? {
            Value::Array(a) => a,
            _ => return Err(format!("{entity}.json should be a list of records")),
        };
        let expected = &manifest[&entity];
        if expected["count"].as_u64() != Some(records.len() as u64) {
            return Err(format!(
                "{entity}: the export listed {} records, the file has {}.",
                expected["count"],
                records.len()
            ));
        }
        let got = entity_hash(&entity, &records, &file_hash);
        if expected["hash"].as_str() != Some(got.as_str()) {
            return Err(format!("{entity}: the records don't match the export's hash. Export again rather than import a changed copy."));
        }
        // An entity this server has no schema for is checked like the rest, then left out.
        let Some(schema) = store.schemas.get(&entity) else {
            report.unknown.push(entity);
            continue;
        };
        let allowed: BTreeSet<&str> = schema["properties"]
            .as_object()
            .map(|p| p.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let mut kept = Vec::with_capacity(records.len());
        for r in &records {
            let Value::Object(fields) = r else {
                return Err(format!("{entity}: a record isn't an object"));
            };
            let mut out = Map::new();
            for (k, v) in fields {
                if allowed.contains(k.as_str())
                    || STANDARD_FIELDS.contains(&k.as_str())
                    || (entity == "User" && BUILT_IN_USER_FIELDS.contains(&k.as_str()))
                {
                    out.insert(k.clone(), v.clone());
                } else {
                    report
                        .dropped
                        .entry(entity.clone())
                        .or_default()
                        .insert(k.clone());
                }
            }
            for (e, field) in FILE_FIELDS {
                if e == entity {
                    if let Some(uri) = out.get(field).and_then(Value::as_str) {
                        if !uri.is_empty() && !file_map.contains_key(uri) {
                            return Err(format!(
                                "{entity} {}: its file isn't in the export.",
                                out["id"]
                            ));
                        }
                    }
                }
            }
            kept.push(Value::Object(out));
        }
        // Oldest first, so the store's own order follows the original one.
        kept.sort_by(|a, b| {
            a["created_date"]
                .as_str()
                .cmp(&b["created_date"].as_str())
                .then(a["id"].as_str().cmp(&b["id"].as_str()))
        });
        prepared.push((entity, kept));
    }
    if manifest.as_object().is_some_and(|m| {
        m.keys()
            .any(|k| !prepared.iter().any(|(e, _)| e == k) && !report.unknown.contains(k))
    }) {
        return Err("The export's manifest lists an entity whose file is missing.".into());
    }

    // Now write, in one database transaction: if a record is refused, no record is kept. (Files
    // stored before that stay on disk, unreferenced; the site is new, so it can simply be removed.)
    // After a rollback the store forgets what it had read into memory, so it can't show records
    // the database no longer has.
    store
        .with_db(|db| db.execute_batch("BEGIN"))
        .map_err(|e| e.to_string())?;
    let written = write_all(
        store,
        files,
        dir,
        &file_hashes,
        &file_map,
        prepared,
        &mut report,
    );
    let end = if written.is_ok() {
        "COMMIT"
    } else {
        "ROLLBACK"
    };
    let ended = store
        .with_db(|db| db.execute_batch(end))
        .map_err(|e| e.to_string());
    if written.is_err() || ended.is_err() {
        store.forget_cached();
    }
    ended?;
    written?;
    Ok(report)
}

fn write_all(
    store: &Store,
    files: &FileStore,
    dir: &Path,
    file_hashes: &BTreeSet<String>,
    file_map: &BTreeMap<String, String>,
    prepared: Vec<(String, Vec<Value>)>,
    report: &mut Report,
) -> Result<(), String> {
    let mut stored_uri: BTreeMap<String, String> = BTreeMap::new();
    for hash in file_hashes {
        // One file in memory at a time, checked again in case it changed since the first check.
        let bytes = std::fs::read(dir.join("files").join(hash))
            .map_err(|e| format!("The file {hash} is missing: {e}"))?;
        if hex(&Sha256::digest(&bytes)) != *hash {
            return Err(format!(
                "The file {hash} changed during the import. Nothing was kept: export again."
            ));
        }
        let uri = files
            .upload(&bytes)
            .map_err(|e| format!("Couldn't store a file: {e}"))?;
        stored_uri.insert(hash.clone(), uri);
        report.files += 1;
    }
    for (entity, records) in prepared {
        for mut r in records {
            for (e, field) in FILE_FIELDS {
                if e == entity {
                    if let Some(hash) = r[field].as_str().and_then(|u| file_map.get(u)) {
                        r[field] = json!(stored_uri[hash]);
                    }
                }
            }
            store
                .import_row(&entity, &r)
                .map_err(|e| format!("{entity} {}: {}", r["id"], e.message))?;
        }
        let n: i64 = store
            .with_db(|db| {
                db.query_row(
                    "SELECT COUNT(*) FROM records WHERE entity = ?",
                    [&entity],
                    |r| r.get(0),
                )
            })
            .map_err(|e| e.to_string())?;
        report.counts.insert(entity.clone(), n as usize);
    }
    Ok(())
}
