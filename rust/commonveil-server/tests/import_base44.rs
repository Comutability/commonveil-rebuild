//! `commonveil-server import-base44`: copying a Base44-hosted site's export into a new site
//! (docs/HOSTING_MOVE.md). The hash vector here is also in tests/hostingExport.test.mjs, so the
//! export script and the import agree.
use std::collections::HashMap;
use std::path::Path;

use commonveil_server::config::Config;
use commonveil_server::import_base44::{canonical, entity_hash, run};
use commonveil_server::App;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn app(dir: &Path) -> std::sync::Arc<App> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let env: HashMap<String, String> = [
        ("DATA_DIR", dir.to_str().unwrap()),
        ("SITE_URL", "https://cv.example"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    App::new(
        Config::load(&env, &root).unwrap(),
        &root.join("base44/entities"),
    )
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const PART: &[u8] = b"an encrypted file part";

fn records() -> Vec<(&'static str, Vec<Value>)> {
    vec![
        (
            "CvAccount",
            vec![
                json!({ "id": "acct0000001", "created_date": "2026-10-01T09:00:00.000000", "updated_date": "2026-11-02T10:00:00.000000", "created_by": "service", "user_id": "user0000001", "kind": "password", "password": "pbkdf2$hash", "owner_pub": "", "failed": 0, "email": "", "is_sample": false }),
            ],
        ),
        (
            "Attachment",
            vec![
                json!({ "id": "att00000001", "created_date": "2026-11-05T12:00:00.000000", "updated_date": "2026-11-05T12:00:00.000000", "scope": "conversation", "scope_id": "conv0000001", "channel_id": "", "owner_id": "user0000001", "msg_id": "msg00000001", "part": 0, "parts": 1, "size": PART.len(), "file_uri": "private://base44/abc", "swept_at": "" }),
            ],
        ),
    ]
}

/// Writes an export folder as the export (src/lib/hostingExport.js) does.
fn export(dir: &Path, recs: &[(&str, Vec<Value>)], file: &[u8]) {
    let h = hex(&Sha256::digest(file));
    std::fs::create_dir_all(dir.join("files")).unwrap();
    std::fs::write(dir.join("files").join(&h), file).unwrap();
    std::fs::write(
        dir.join("files.json"),
        json!({ "private://base44/abc": h }).to_string(),
    )
    .unwrap();
    let map = |u: &str| (u == "private://base44/abc").then(|| hex(&Sha256::digest(PART)));
    let mut manifest = serde_json::Map::new();
    for (entity, rows) in recs {
        std::fs::write(
            dir.join(format!("{entity}.json")),
            Value::Array(rows.clone()).to_string(),
        )
        .unwrap();
        manifest.insert(
            entity.to_string(),
            json!({ "count": rows.len(), "hash": entity_hash(entity, rows, &map) }),
        );
    }
    std::fs::write(
        dir.join("manifest.json"),
        Value::Object(manifest).to_string(),
    )
    .unwrap();
}

#[test]
fn canonical_json_matches_javascript() {
    // The same vector as tests/hostingExport.test.mjs.
    let v =
        json!({ "b": [1, 2.0, 2.5, "x"], "a": { "é": true, "Z": null, "z": "q\"\n" }, "n": -0.0 });
    assert_eq!(
        canonical(&v),
        r#"{"a":{"Z":null,"z":"q\"\n","é":true},"b":[1,2,2.5,"x"],"n":0}"#
    );
    let rows = vec![
        json!({ "id": "b", "file_uri": "u1" }),
        json!({ "id": "a", "x": 1 }),
    ];
    let h = entity_hash("Attachment", &rows, &|u| {
        (u == "u1").then(|| "00".repeat(32))
    });
    let zeros = "00".repeat(32);
    let lines = format!(
        "{}\n{{\"file_uri\":\"sha256:{zeros}\",\"id\":\"b\"}}",
        r#"{"id":"a","x":1}"#
    );
    assert_eq!(h, hex(&Sha256::digest(lines.as_bytes())));
}

#[test]
fn the_export_and_the_import_hash_alike() {
    // The same records and hash as tests/hostingExport.test.mjs, computed by the browser export.
    let rows = vec![
        json!({ "id": "b2", "body": "café ✓", "n": 2.0, "nested": { "z": 1, "a": [true, null, 1.5] } }),
        json!({ "id": "a1", "file_uri": "private/one", "size": 3, "é": "x", "Z": "upper" }),
    ];
    let file = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let h = entity_hash("Attachment", &rows, &|u| {
        (u == "private/one").then(|| file.to_string())
    });
    assert_eq!(
        h,
        "8eda5df938c5280cdfac3fc01b833a6054b0aed99dbd170d400d73ab5ab24963"
    );
}

#[test]
fn a_copy_keeps_ids_dates_and_files_and_reports_what_it_left_out() {
    let site = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    export(out.path(), &records(), PART);
    let app = app(site.path());
    let report = run(&app.store, &app.files, out.path()).unwrap();
    assert_eq!(report.counts["CvAccount"], 1);
    assert_eq!(report.counts["Attachment"], 1);
    assert_eq!(report.files, 1);
    assert_eq!(
        report.dropped["CvAccount"].iter().collect::<Vec<_>>(),
        vec!["is_sample"]
    );

    let acct = app.store.get("CvAccount", "acct0000001").unwrap();
    assert_eq!(acct["created_date"], "2026-10-01T09:00:00.000000");
    assert_eq!(acct["updated_date"], "2026-11-02T10:00:00.000000");
    assert_eq!(acct["password"], "pbkdf2$hash");
    assert!(acct.get("is_sample").is_none());

    // The attachment points at a copy stored here, with the same bytes.
    let att = app.store.get("Attachment", "att00000001").unwrap();
    let uri = att["file_uri"].as_str().unwrap();
    assert!(uri.starts_with("private://") && uri != "private://base44/abc");
    let now = commonveil_server::sessions::now_ms();
    let link = app.files.signed_url(uri, 60.0, now).unwrap();
    let tail = link.split("/api/files/").nth(1).unwrap();
    let (name, query) = tail.split_once('?').unwrap();
    let q: HashMap<&str, &str> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    let path = app.files.open(name, q["exp"], q["sig"], now).unwrap();
    assert_eq!(std::fs::read(path).unwrap(), PART);
}

#[test]
fn it_refuses_a_site_that_already_has_accounts() {
    let site = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    export(out.path(), &records(), PART);
    let app = app(site.path());
    app.store
        .create("CvAccount", &json!({ "user_id": "someone" }), None)
        .unwrap();
    let err = run(&app.store, &app.files, out.path()).unwrap_err();
    assert!(err.contains("already has accounts"), "{err}");
}

#[test]
fn a_changed_record_or_file_stops_it_before_anything_is_written() {
    // A record edited after the export.
    let site = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    export(out.path(), &records(), PART);
    let mut recs = records();
    recs[0].1[0]["kind"] = json!("platform");
    std::fs::write(
        out.path().join("CvAccount.json"),
        Value::Array(recs[0].1.clone()).to_string(),
    )
    .unwrap();
    let app = app(site.path());
    assert!(run(&app.store, &app.files, out.path())
        .unwrap_err()
        .contains("hash"));
    assert!(
        app.store.get("CvAccount", "acct0000001").is_err(),
        "nothing written"
    );

    // A file altered in transit.
    let out = tempfile::tempdir().unwrap();
    export(out.path(), &records(), PART);
    let h = hex(&Sha256::digest(PART));
    std::fs::write(out.path().join("files").join(&h), b"something else").unwrap();
    assert!(run(&app.store, &app.files, out.path())
        .unwrap_err()
        .contains("doesn't match"));
    assert!(
        app.store.get("Attachment", "att00000001").is_err(),
        "nothing written"
    );
}

#[test]
fn a_record_that_cant_be_stored_rolls_back_the_rest() {
    let site = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let mut recs = records();
    // Two accounts with the same id: the second is refused, so the first mustn't stay.
    let dup = recs[0].1[0].clone();
    recs[0].1.push(dup);
    export(out.path(), &recs, PART);
    let site_db = site.path().to_path_buf();
    {
        let app = app(&site_db);
        assert!(run(&app.store, &app.files, out.path())
            .unwrap_err()
            .contains("taken"));
    }
    // Reopened from disk, the site is still empty.
    let app = app(&site_db);
    assert!(app.store.get("CvAccount", "acct0000001").is_err());
    assert!(app.store.get("Attachment", "att00000001").is_err());
}

#[test]
fn after_a_rollback_the_same_store_shows_nothing_and_can_import_again() {
    let site = tempfile::tempdir().unwrap();
    let app = app(site.path());
    let bad = tempfile::tempdir().unwrap();
    let mut recs = records();
    let dup = recs[0].1[0].clone();
    recs[0].1.push(dup);
    export(bad.path(), &recs, PART);
    assert!(run(&app.store, &app.files, bad.path()).is_err());
    assert!(
        app.store.get("CvAccount", "acct0000001").is_err(),
        "not left in memory"
    );
    // A good export then goes in, through the same store.
    let good = tempfile::tempdir().unwrap();
    export(good.path(), &records(), PART);
    run(&app.store, &app.files, good.path()).unwrap();
    assert!(app.store.get("CvAccount", "acct0000001").is_ok());
}

#[test]
fn accounts_keep_their_security_epoch_and_users_their_email() {
    let site = tempfile::tempdir().unwrap();
    let app = app(site.path());
    let out = tempfile::tempdir().unwrap();
    let mut recs = records();
    recs[0].1[0]["security_epoch"] = json!(1);
    recs.push((
        "CvDevice",
        vec![json!({ "id": "dev00000001", "created_date": "2026-10-01T09:00:00.000000", "updated_date": "2026-10-01T09:00:00.000000", "user_id": "user0000001" })],
    ));
    recs.push((
        "User",
        vec![json!({ "id": "user0000001", "created_date": "2026-10-01T09:00:00.000000", "updated_date": "2026-10-01T09:00:00.000000", "email": "alice@example.test", "full_name": "Alice", "role": "user" })],
    ));
    export(out.path(), &recs, PART);
    let report = run(&app.store, &app.files, out.path()).unwrap();
    assert!(!report
        .dropped
        .get("CvAccount")
        .is_some_and(|d| d.contains("security_epoch")));
    assert!(!report.dropped.contains_key("User"), "{:?}", report.dropped);
    let user = app.store.get("User", "user0000001").unwrap();
    assert_eq!(user["email"], "alice@example.test");
    assert_eq!(user["full_name"], "Alice");
    assert_eq!(
        commonveil_server::sessions::security_epoch(&app.store, "user0000001"),
        1
    );
    // A session from before the password change (epoch 0) is refused; one from after is accepted.
    use commonveil_server::sessions::{live_session, Session};
    let session = |epoch| Session {
        user_id: "user0000001".into(),
        device_id: "dev00000001".into(),
        epoch,
    };
    assert!(!live_session(&app.store, "user0000001", Some(&session(0))));
    assert!(live_session(&app.store, "user0000001", Some(&session(1))));
}

#[test]
fn an_entity_this_server_doesnt_know_is_still_checked() {
    let site = tempfile::tempdir().unwrap();
    let app = app(site.path());
    let out = tempfile::tempdir().unwrap();
    let mut recs = records();
    recs.push((
        "NotAnEntity",
        vec![json!({ "id": "x1" }), json!({ "id": "x2" })],
    ));
    export(out.path(), &recs, PART);
    // Truncated after the export: refused, even though it wouldn't be imported.
    std::fs::write(out.path().join("NotAnEntity.json"), r#"[{"id":"x1"}]"#).unwrap();
    assert!(run(&app.store, &app.files, out.path())
        .unwrap_err()
        .contains("NotAnEntity"));
    // Intact: left out and listed.
    let out = tempfile::tempdir().unwrap();
    export(out.path(), &recs, PART);
    let report = run(&app.store, &app.files, out.path()).unwrap();
    assert_eq!(report.unknown, vec!["NotAnEntity".to_string()]);
}
