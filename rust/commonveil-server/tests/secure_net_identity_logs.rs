//! SNIP-0013 identity logs on the experimental Secure Net relay: the person
//! holds every key, this site only checks, stores, receipts and serves.
use commonveil_server::secure_net_relay::Relay;
use secure_net_core::api::call;
use secure_net_core::signed::SigningKey;
use serde_json::{json, Value};
use tempfile::tempdir;

const T0: i64 = 1_800_000_000_000;
const H: i64 = 3_600_000;
const ADMIN: &str = "test-only-admin-credential-0123456789";
const HOST: &str = "relay.example";

fn ok(req: Value) -> Value {
    call(&req).unwrap_or_else(|e| panic!("{}: {}", e.code, e.message))
}
fn id_of(record: &Value) -> String {
    ok(json!({ "op": "recordId", "record": record })).as_str().unwrap().to_string()
}
fn status<T>(r: Result<T, commonveil_server::secure_net_relay::RelayError>) -> (u16, &'static str) {
    let e = r.err().expect("should have been refused");
    (e.status, e.code)
}

struct Person {
    account: Value,
    recovery: Value,
    genesis: Value,
    devices: Value,
}

fn person(hosts: &[&str]) -> Person {
    let account = ok(json!({ "op": "createAccount" }));
    let recovery = ok(json!({ "op": "createAccount" }));
    let genesis = ok(json!({ "op": "identity.genesis", "account": account, "params": {
        "recovery": [recovery["publicKey"]], "handles": [format!("alex@{}", hosts[0])], "hosts": hosts, "now": T0 } }));
    let device = ok(json!({ "op": "createDevice" }));
    let devices = ok(json!({ "op": "signDeviceList", "account": account, "devices": [{ "kid": device["kid"], "sign": device["sign"]["publicKey"], "dh": device["dh"]["pk"] }], "seq": 1, "now": T0 }));
    Person { account, recovery, genesis, devices }
}

fn resolved(ops: &[&Value]) -> Value {
    let actor = ok(json!({ "op": "identity.actorId", "genesis": ops[0] }));
    ok(json!({ "op": "identity.resolve", "ops": ops, "receipts": [], "siteKeys": {}, "expect": actor }))
}

/// A device list and actor document signed by `account` for the head of `ops`.
fn document(account: &Value, ops: &[&Value], now: i64) -> Value {
    let r = resolved(ops);
    let device = ok(json!({ "op": "createDevice" }));
    let devices = ok(json!({ "op": "signDeviceList", "account": account, "devices": [{ "kid": device["kid"], "sign": device["sign"]["publicKey"], "dh": device["dh"]["pk"] }], "seq": 1, "now": now }));
    ok(json!({ "op": "identity.actorDocument", "account": account, "resolved": r, "params": { "devices": devices, "now": now } }))
}

fn submit(doc: &Value, ops: &[&Value]) -> Value {
    json!({ "document": doc, "log": { "ops": ops, "receipts": [] } })
}

#[test]
fn hosts_a_log_receipts_it_and_follows_key_changes_but_never_rollbacks() {
    let dir = tempdir().unwrap();
    let key = SigningKey::generate(true);
    let mut relay = Relay::open(dir.path(), HOST).unwrap();
    let p = person(&[HOST]);
    let r = resolved(&[&p.genesis]);
    let doc = ok(json!({ "op": "identity.actorDocument", "account": p.account, "resolved": r, "params": { "devices": p.devices, "now": T0 } }));

    assert_eq!(status(relay.register_actor_v2("nope", ADMIN, &submit(&doc, &[&p.genesis]), &key, T0)).0, 401);
    let made = relay.register_actor_v2(ADMIN, ADMIN, &submit(&doc, &[&p.genesis]), &key, T0).unwrap();
    let actor = made["actor"].as_str().unwrap().to_string();
    let token = made["credential"].as_str().unwrap().to_string();
    assert_eq!(made["handle"], format!("alex@{HOST}"));

    // The hosted log carries this site's receipt, checkable with its published key.
    let log = relay.public_log(&actor, &key).unwrap();
    assert_eq!(log["receipts"].as_array().unwrap().len(), 1);
    assert_eq!(log["receiptKeys"][HOST], key.public_key.as_str());
    let times = ok(json!({ "op": "identity.resolve", "ops": log["ops"], "receipts": log["receipts"], "siteKeys": log["receiptKeys"], "expect": actor }));
    assert_eq!(times["status"], "ok");
    assert_eq!(relay.public_actor(&actor).unwrap(), doc);
    assert_eq!(relay.v2_actor_for_handle(&format!("alex@{HOST}")).unwrap().as_deref(), Some(actor.as_str()));

    // The person changes their account key; the id stays the same.
    let new_account = ok(json!({ "op": "createAccount" }));
    let op2 = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": new_account["publicKey"] }, "now": T0 + H }));
    let doc2 = document(&new_account, &[&p.genesis, &op2], T0 + H);
    assert_eq!(status(relay.update_actor_v2("not the holder's credential, wrong", &submit(&doc2, &[&op2]), &key, T0 + H)).0, 401);
    let up = relay.update_actor_v2(&token, &submit(&doc2, &[&op2]), &key, T0 + H).unwrap();
    assert_eq!(up["actor"], actor.as_str());
    assert_eq!(up["log"]["head"], id_of(&op2).as_str());
    assert_eq!(relay.public_log(&actor, &key).unwrap()["receipts"].as_array().unwrap().len(), 2);

    // Someone with the old account key signs a sibling of genesis: this site refuses it (it follows
    // the owner) but receipts it once, so it can witness the attempt.
    let thief = ok(json!({ "op": "createAccount" }));
    let sibling = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": thief["publicKey"] }, "now": T0 + 2 * H }));
    assert_eq!(relay.append_log(&actor, &json!({ "ops": [sibling] }), &key, T0 + 2 * H).unwrap()["added"], 0);
    assert_eq!(relay.public_log(&actor, &key).unwrap()["receipts"].as_array().unwrap().len(), 3);
    assert_eq!(relay.append_log(&actor, &json!({ "ops": [sibling] }), &key, T0 + 3 * H).unwrap()["added"], 0);
    assert_eq!(relay.public_log(&actor, &key).unwrap()["receipts"].as_array().unwrap().len(), 3, "once per point");
    // The old document, for the old head, is refused now; so is resending the current one.
    assert_eq!(status(relay.update_actor_v2(&token, &submit(&doc, &[&p.genesis]), &key, T0 + 2 * H)), (400, "BAD_ACTOR"));
    assert_eq!(status(relay.update_actor_v2(&token, &submit(&doc2, &[]), &key, T0 + 2 * H)), (409, "STALE_ACTOR"));
}

#[test]
fn a_fork_with_only_this_sites_receipts_is_not_decided_automatically() {
    let dir = tempdir().unwrap();
    let key = SigningKey::generate(true);
    let mut relay = Relay::open(dir.path(), HOST).unwrap();
    let p = person(&[HOST]);
    let doc = document(&p.account, &[&p.genesis], T0);
    let token = relay.register_actor_v2(ADMIN, ADMIN, &submit(&doc, &[&p.genesis]), &key, T0).unwrap()["credential"].as_str().unwrap().to_string();

    // A thief with the account key moves the identity first...
    let thief = ok(json!({ "op": "createAccount" }));
    let stolen = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "account": thief["publicKey"], "recovery": [] }, "now": T0 + H }));
    let thief_doc = document(&thief, &[&p.genesis, &stolen], T0 + H);
    relay.update_actor_v2(&token, &submit(&thief_doc, &[&stolen]), &key, T0 + H).unwrap();
    // ...and the owner recovers from genesis. One site's receipts are not three
    // independent witnesses, so this site keeps its pin until a person decides.
    let fresh = ok(json!({ "op": "createAccount" }));
    let recovery = ok(json!({ "op": "identity.next", "signer": p.recovery, "prev": p.genesis, "changes": { "account": fresh["publicKey"] }, "now": T0 + 2 * H }));
    let early_doc = document(&fresh, &[&p.genesis, &recovery], T0 + 2 * H);
    assert_eq!(status(relay.update_actor_v2(&token, &submit(&early_doc, &[&recovery]), &key, T0 + 2 * H)), (400, "BAD_ACTOR"));
    let actor = doc["body"]["id"].as_str().unwrap();
    let log = relay.public_log(actor, &key).unwrap();
    assert_eq!(log["ops"].as_array().unwrap().len(), 2, "a refused update stores nothing");
    assert_eq!(log["head"], id_of(&stolen).as_str());
    // The owner (who may have lost the credential to the thief) sends the signed recovery
    // without one: it is stored and receipted, so other sites can weigh it, and the conflict shows.
    let sent = relay.append_log(actor, &json!({ "ops": [recovery] }), &key, T0 + 2 * H).unwrap();
    assert_eq!(sent["added"], 1);
    assert_eq!(sent["conflicts"].as_array().unwrap().len(), 1);
    let log = relay.public_log(actor, &key).unwrap();
    assert_eq!(log["ops"].as_array().unwrap().len(), 3);
    assert_eq!(log["receipts"].as_array().unwrap().len(), 3);
    assert_eq!(log["head"], id_of(&stolen).as_str(), "the followed head moves only with a document");
    // Unsigned junk is refused and stores nothing.
    let mut junk = recovery.clone();
    junk["body"]["window"] = json!(99);
    assert_eq!(relay.append_log(actor, &json!({ "ops": [junk] }), &key, T0 + 3 * H).unwrap()["added"], 0);
    assert_eq!(status(relay.append_log("AAAAAAAAAAAAAAAAAAAAAA", &json!({ "ops": [recovery] }), &key, T0)).0, 404);
    // The person decides for their recovery; the operator records it, and the owner's document
    // for the recovered head is then accepted with the owner's own new account key.
    assert_eq!(status(relay.choose_head("nope", ADMIN, &json!({ "actor": actor, "head": id_of(&recovery) }))).0, 401);
    relay.choose_head(ADMIN, ADMIN, &json!({ "actor": actor, "head": id_of(&recovery) })).unwrap();
    let owner_doc = document(&fresh, &[&p.genesis, &recovery], T0 + 3 * H);
    let back = relay.update_actor_v2(&token, &submit(&owner_doc, &[]), &key, T0 + 3 * H).unwrap();
    assert_eq!(back["log"]["head"], id_of(&recovery).as_str());
}

#[test]
fn wrong_site_taken_handles_and_ended_identities() {
    let dir = tempdir().unwrap();
    let key = SigningKey::generate(true);
    let mut relay = Relay::open(dir.path(), HOST).unwrap();

    let elsewhere = person(&["other.example"]);
    let doc = document(&elsewhere.account, &[&elsewhere.genesis], T0);
    assert_eq!(status(relay.register_actor_v2(ADMIN, ADMIN, &submit(&doc, &[&elsewhere.genesis]), &key, T0)), (400, "WRONG_SITE"));

    let p = person(&[HOST]);
    let doc = document(&p.account, &[&p.genesis], T0);
    let made = relay.register_actor_v2(ADMIN, ADMIN, &submit(&doc, &[&p.genesis]), &key, T0).unwrap();
    let (actor, token) = (made["actor"].as_str().unwrap().to_string(), made["credential"].as_str().unwrap().to_string());

    let twin = person(&[HOST]);
    let twin_doc = document(&twin.account, &[&twin.genesis], T0);
    assert_eq!(status(relay.register_actor_v2(ADMIN, ADMIN, &submit(&twin_doc, &[&twin.genesis]), &key, T0)), (409, "HANDLE_TAKEN"));

    // Ending the identity: relaying stops, the log stays visible with the end.
    let end = ok(json!({ "op": "identity.next", "signer": p.account, "prev": p.genesis, "changes": { "end": true }, "now": T0 + H }));
    assert_eq!(status(relay.update_actor_v2(&token, &submit(&doc, &[&end]), &key, T0 + H)), (409, "IDENTITY_ENDED"));
    assert_eq!(status(relay.public_actor(&actor)).0, 404);
    assert_eq!(status(relay.update_actor_v2(&token, &submit(&doc, &[]), &key, T0 + 2 * H)).0, 403);
    let log = relay.public_log(&actor, &key).unwrap();
    assert_eq!(log["head"], id_of(&end).as_str());
}
