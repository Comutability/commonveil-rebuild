//! Admin commands for a self-hosted site (server/cli.mjs), run inside the container:
//!   docker compose exec app commonveil-server <command> [arguments]
//!
//!   make-admin <username>     give an account the admin role (or an older account's email)
//!   make-owner <username>     transfer site ownership using the operator-only container console
//!   reset-password <username> set a temporary password and print it
//!   setup-code                the one-time code for creating a new site's first (admin) account
//!   backup                    copy the database to DATA_DIR/backups
//!   import-base44 <folder>    copy a Base44-hosted site's export into this new, empty site
//!                             (docs/HOSTING_MOVE.md; the owner's admin page exports the folder)
//!   version                   print this site's version
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::config::Config;

fn fail(message: &str) -> i32 {
    eprintln!("{message}");
    1
}

/// Run one command; returns the process exit code.
pub fn run(config: &Config, args: &[String]) -> i32 {
    let (command, arg) = (
        args.first().map(String::as_str).unwrap_or(""),
        args.get(1).cloned().unwrap_or_default(),
    );
    if command == "version" {
        println!("{}", config.version);
        return 0;
    }
    if command == "import-base44" {
        return import_base44(config, &arg);
    }
    let db = match Connection::open(&config.db_file) {
        Ok(db) => db,
        Err(e) => return fail(&format!("Couldn't open the database: {e}")),
    };
    let record = |entity: &str, id: &str| -> Option<Value> {
        db.query_row(
            "SELECT data FROM records WHERE entity = ? AND id = ?",
            params![entity, id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|d| serde_json::from_str(&d).ok())
    };
    let save = |entity: &str, id: &str, data: &Value| {
        db.execute(
            "UPDATE records SET data = ? WHERE entity = ? AND id = ?",
            params![data.to_string(), entity, id],
        )
    };
    // The account id for a username.
    let user_id_for = |name: &str| -> Option<String> {
        let n = name.trim().trim_start_matches('@').to_lowercase();
        let p: Option<String> = db.query_row("SELECT data FROM records WHERE entity = 'Profile' AND json_extract(data, '$.username_key') = ? LIMIT 1", [n], |r| r.get(0)).optional().ok().flatten();
        p.and_then(|d| serde_json::from_str::<Value>(&d).ok())
            .and_then(|v| v["user_id"].as_str().map(String::from))
    };
    match command {
        "make-admin" => {
            let id = user_id_for(&arg);
            let table = if id.as_deref().is_some_and(|i| record("Person", i).is_some()) { "Person" } else { "User" };
            let Some((id, mut user)) = id.and_then(|i| record(table, &i).map(|u| (i, u))) else { return fail(&format!("No account for {arg}")) };
            user["role"] = json!("admin");
            if save(table, &id, &user).is_err() {
                return fail("Couldn't save the change.");
            }
            println!("{arg} is now an admin. (Restart the app for it to take effect: docker compose restart app)");
            0
        }
        "make-owner" => {
            let id = user_id_for(&arg);
            let table = if id.as_deref().is_some_and(|i| record("Person",i).is_some()) {"Person"}else{"User"};
            let Some((id,mut user))=id.and_then(|i|record(table,&i).map(|u|(i,u))) else {
                return fail(&format!("No account for {arg}"));
            };
            user["role"]=json!("admin");
            user["site_owner"]=json!(true);
            if db.execute_batch("BEGIN IMMEDIATE TRANSACTION").is_err(){return fail("Couldn't acquire the owner transfer lock.")}
            let clear=db.execute(
                "UPDATE records SET data=json_set(data,'$.site_owner',json('false')) WHERE entity IN ('Person','User') AND json_extract(data,'$.site_owner')=1",
                []
            );
            let saved=if clear.is_ok(){save(table,&id,&user)}else{clear};
            if saved.is_err()||db.execute_batch("COMMIT").is_err(){
                let _=db.execute_batch("ROLLBACK");
                return fail("Couldn't transfer site ownership.");
            }
            println!("Transferred site ownership to {arg}. Restart the app: docker compose restart app");
            0
        }
        "reset-password" => {
            let row: Option<(String, String)> = user_id_for(&arg).and_then(|id| {
                db.query_row("SELECT id, data FROM records WHERE entity = 'CvAccount' AND json_extract(data, '$.user_id') = ? LIMIT 1", [id], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten()
            });
            let Some((row_id, data)) = row else { return fail(&format!("No account for {arg}")) };
            // A one-off password, to be changed after signing in. A new browser still has to be
            // confirmed, and messages still need the recovery phrase or another device.
            let temporary = URL_SAFE_NO_PAD.encode(crate::crypto::random_bytes(12));
            let mut acct: Value = serde_json::from_str(&data).unwrap_or(json!({}));
            let epoch = crate::js::to_number(acct.get("security_epoch"));
            acct["password"] = json!(crate::crypto::hash_password(&temporary, config.password_rounds));
            acct["failed"] = json!(0);
            // Sessions made before this can no longer change how the account is protected.
            acct["security_epoch"] = crate::js::number_value(if epoch.is_nan() { 0.0 } else { epoch } + 1.0);
            if save("CvAccount", &row_id, &acct).is_err() {
                return fail("Couldn't save the change.");
            }
            println!("Give this temporary password to {arg}, once you're sure it's them, and ask them to change it:\n{temporary}\n(Restart the app for it to take effect: docker compose restart app)");
            0
        }
        "setup-code" => {
            let file = config.data_dir.join("setup-code");
            match std::fs::read_to_string(&file) {
                Ok(code) => {
                    println!("{}", code.trim());
                    0
                }
                Err(_) => fail("There's no setup code: this site already has an admin. Use make-admin to add another."),
            }
        }
        "backup" => {
            let dir = config.data_dir.join("backups");
            let _ = std::fs::create_dir_all(&dir);
            let stamp = crate::shared::iso(crate::sessions::now_ms()).replace([':', '.'], "-");
            let file = dir.join(format!("commonveil-{}-{stamp}.db", config.version));
            match db.execute("VACUUM INTO ?", [file.to_string_lossy().as_ref()]) {
                Ok(_) => {
                    println!("Saved {}", file.display());
                    0
                }
                Err(e) => fail(&format!("The backup couldn't be made: {e}")),
            }
        }
        _ => fail(&format!("Unknown command {command}. Try: make-admin, make-owner, reset-password, setup-code, backup, import-base44, version")),
    }
}

fn import_base44(config: &Config, folder: &str) -> i32 {
    if folder.is_empty() {
        return fail("Give the folder the export was written to: import-base44 <folder>");
    }
    let entities = std::env::var("ENTITIES_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| crate::config::app_root().join("base44/entities"));
    // Never fall back to an in-memory database here: the import would report success and keep nothing.
    let Some(db_file) = config.db_file.to_str() else {
        return fail("The data directory's path must be valid UTF-8 to import into it.");
    };
    let store = match crate::store::Store::open(db_file, crate::store::load_schemas(&entities)) {
        Ok(s) => s,
        Err(e) => return fail(&format!("Couldn't open the database: {e}")),
    };
    let files =
        crate::file_store::FileStore::new(&config.files_dir, &config.secret, &config.site_url);
    match crate::import_base44::run(&store, &files, std::path::Path::new(folder)) {
        Ok(report) => {
            for (entity, n) in &report.counts {
                println!("{entity}: {n}");
            }
            println!("Files: {}", report.files);
            for (entity, fields) in &report.dropped {
                println!(
                    "Left out of {entity} (not in its schema): {}",
                    fields.iter().cloned().collect::<Vec<_>>().join(", ")
                );
            }
            for entity in &report.unknown {
                println!("Not imported (this server has no {entity}): {entity}.json");
            }
            println!("Done. Every count and hash matched the export.");
            0
        }
        Err(e) => fail(&e),
    }
}
