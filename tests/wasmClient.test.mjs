// The client core (rust/commonveil-client) as WebAssembly gives the same answers as the
// JavaScript copy of Secure Net the app uses today (packages/secure-net), and each reads what
// the other writes, for the building blocks it covers so far (rust/README.md, "The client core").
// The app moves onto the WebAssembly step by step, and each step adds its checks here.
//
// The WebAssembly is built in CI (the `wasm` job); without a build in wasm-pkg/nodejs these tests
// are skipped, unless WASM_REQUIRED is set, as CI sets it. To run them locally, build it as that job does.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { canonical } from "../packages/secure-net/src/crypto/canonical.js";
import { fromB64, toB64, utf8 } from "../packages/secure-net/src/crypto/encoding.js";
import { kemKeygen, kemOpen, kemPublicFromSecret, kemSeal } from "../packages/secure-net/src/crypto/kem.js";
import { linkCode, safetyFingerprint, safetyNumber } from "../packages/secure-net/src/crypto/identity.js";
import { exportPkcs8, exportRaw, generateEcdh, generateEcdsa, importEcdhPrivate, openSealed, sealTo, signBytes, verifyWithRaw } from "../packages/secure-net/src/crypto/primitives.js";
import { generateRecoveryPhrase, isValidPhrase } from "../packages/secure-net/src/crypto/recovery.js";
import { phraseFromPrivateKey, privateKeyFromPhrase } from "../packages/secure-net/src/crypto/owner.js";
import { generationCommit, ratchetTo, stepAt } from "../packages/secure-net/src/crypto/serverKeys.js";

const PKG = path.resolve(import.meta.dirname, "../wasm-pkg/nodejs/commonveil_client.js");
const built = fs.existsSync(PKG);
// CI sets WASM_REQUIRED, so a missing build fails there instead of skipping.
if (!built && process.env.WASM_REQUIRED) throw new Error(`The WebAssembly build is missing: ${PKG}`);
const wasm = built ? createRequire(import.meta.url)(PKG) : null;
const skip = built ? false : "the WebAssembly isn't built here (CI's wasm job builds it)";

/** One call into the WebAssembly: its answer, or it throws with Secure Net's error code. */
function call(op, request = {}) {
  const reply = JSON.parse(wasm.call(JSON.stringify({ op, ...request })));
  if (reply.error) throw Object.assign(new Error(reply.error.message), { code: reply.error.code });
  return reply.ok;
}

const bytes = (n, start = 1) => Uint8Array.from({ length: n }, (_, i) => (start + i * 7) % 256);
/** A sealed object with one bit of its ciphertext flipped. */
const tampered = (sealed) => {
  const ct = fromB64(sealed.ct);
  ct[ct.length - 1] ^= 1;
  return { ...sealed, ct: toB64(ct) };
};
/** The Secure Net release rust/Cargo.lock pins, which the build must carry. */
const lockedSecureNet = /name = "secure-net-core"\nversion = "([^"]+)"/.exec(fs.readFileSync(path.resolve(import.meta.dirname, "../rust/Cargo.lock"), "utf8"))?.[1];

test("it says which Secure Net it carries", { skip }, () => {
  assert.ok(lockedSecureNet, "rust/Cargo.lock pins secure-net-core");
  assert.equal(wasm.secureNetVersion(), lockedSecureNet);
  assert.equal(wasm.version(), JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, "../package.json"), "utf8")).version);
});

test("canonical text, the bytes every signature covers", { skip }, () => {
  for (const [context, fields] of [
    ["account-key/v1", ["u1", "1", "abc", "2026-11-19T12:00:00.000Z"]],
    ["device-cert/v2", ["ünïcödé", "", "a|b", "😀"]],
    ["test/v12", []],
  ]) {
    assert.equal(call("cv.canonical", { context, fields }), canonical(context, fields), `${context}`);
  }
  assert.throws(() => canonical("test/v1", ["two\nlines"]));
  assert.throws(() => call("cv.canonical", { context: "test/v1", fields: ["two\nlines"] }), { code: "BAD_FORMAT" });
});

test("safety numbers and link codes", { skip }, () => {
  const a = { user_id: "a".repeat(24), digest: "digest-of-a" };
  const b = { user_id: "b".repeat(24), digest: "digest-of-b" };
  assert.equal(call("cv.safetyFingerprint", { userId: a.user_id, digest: a.digest }), safetyFingerprint(a.user_id, a.digest));
  assert.equal(call("cv.safetyNumber", { a: b, b: a }), safetyNumber(b, a));
  const link = { userId: a.user_id, deviceId: "d".repeat(32), signPub: "c2lnbg==", boxPub: "Ym94", accountDigest: "digest-of-a" };
  assert.equal(call("cv.linkCode", link), linkCode(link));
  assert.equal(call("cv.linkCode", { ...link, kemPub: "a2Vt" }), linkCode({ ...link, kemPub: "a2Vt" }));
});

test("post-quantum keys: the same pair from a seed, and each opens what the other seals", { skip }, async () => {
  const seed = bytes(32);
  const js = kemKeygen(seed);
  assert.deepEqual(call("cv.kemKeygen", { seed: toB64(seed) }), js);
  assert.equal(call("cv.kemPublic", { priv: js.kem_priv }), kemPublicFromSecret(js.kem_priv));
  const plaintext = bytes(100, 3);
  const fromJs = await kemSeal(js.kem_pub, plaintext, "test/v1");
  assert.equal(call("cv.kemOpen", { priv: js.kem_priv, sealed: fromJs, context: "test/v1" }), toB64(plaintext));
  const fromRust = call("cv.kemSeal", { pub: js.kem_pub, plaintext: toB64(plaintext), context: "test/v1" });
  assert.deepEqual(await kemOpen(js.kem_priv, fromRust, "test/v1"), plaintext);
  await assert.rejects(kemOpen(js.kem_priv, fromRust, "other/v1"), "bound to its context");
  // The WebAssembly refuses as the JavaScript does: another context, or a flipped bit.
  assert.throws(() => call("cv.kemOpen", { priv: js.kem_priv, sealed: fromJs, context: "other/v1" }));
  assert.throws(() => call("cv.kemOpen", { priv: js.kem_priv, sealed: tampered(fromJs), context: "test/v1" }));
});

test("P-256 signatures verify across the two", { skip }, async () => {
  const pair = await generateEcdsa(true);
  const pub = await exportRaw(pair.publicKey);
  const text = "commonveil/test/v1\n1\nhello";
  const jsSig = await signBytes(pair.privateKey, utf8(text)); // already base64
  assert.equal(call("cv.verifyText", { pub, signature: jsSig, text }), true);
  assert.equal(call("cv.verifyText", { pub, signature: jsSig, text: `${text}!` }), false);
  const rustSig = call("cv.signText", { priv: await exportPkcs8(pair.privateKey), text });
  assert.equal(await verifyWithRaw(pub, rustSig, text), true);
});

test("sealing to a P-256 key opens across the two", { skip }, async () => {
  const pair = await generateEcdh(true);
  const pub = await exportRaw(pair.publicKey);
  const pkcs8 = await exportPkcs8(pair.privateKey);
  const plaintext = bytes(64, 9);
  const fromJs = await sealTo(pub, plaintext, "test/v1");
  assert.equal(call("cv.openSealed", { priv: pkcs8, pub, sealed: fromJs, context: "test/v1" }), toB64(plaintext));
  const fromRust = call("cv.sealTo", { pub, plaintext: toB64(plaintext), context: "test/v1" });
  assert.deepEqual(await openSealed(await importEcdhPrivate(pkcs8), pub, fromRust, "test/v1"), plaintext);
  assert.throws(() => call("cv.openSealed", { priv: pkcs8, pub, sealed: fromJs, context: "other/v1" }));
  assert.throws(() => call("cv.openSealed", { priv: pkcs8, pub, sealed: tampered(fromJs), context: "test/v1" }));
});

test("recovery phrases and owner keys", { skip }, () => {
  const phrase = generateRecoveryPhrase();
  assert.equal(isValidPhrase(phrase), true);
  assert.equal(call("cv.isValidPhrase", { phrase }), true);
  assert.equal(isValidPhrase(`${phrase} extra`), false);
  assert.equal(call("cv.isValidPhrase", { phrase: `${phrase} extra` }), false);
  const key = privateKeyFromPhrase(phrase);
  assert.equal(call("cv.privateKeyFromPhrase", { phrase }), key);
  assert.equal(call("cv.phraseFromPrivateKey", { key }), phraseFromPrivateKey(key));
});

test("server chain keys step and ratchet alike", { skip }, () => {
  const chainId = `${"s".repeat(24)}.l`;
  const startedAt = "2026-11-19T12:00:00.000Z";
  const at = Date.parse(startedAt) + 5 * 3600_000 + 17;
  assert.equal(stepAt(chainId, startedAt, at), 5);
  assert.equal(call("cv.stepAt", { chainId, startedAt, atMs: at }), stepAt(chainId, startedAt, at));
  assert.equal(call("cv.stepAt", { chainId: `${"s".repeat(24)}.h`, startedAt, atMs: at }), 0, "history chains have only step 0");
  const key = bytes(32, 5);
  assert.equal(call("cv.ratchetTo", { key: toB64(key), chainId, generation: 2, fromStep: 0, toStep: 3 }), toB64(ratchetTo(key, chainId, 2, 0, 3)));
  assert.equal(call("cv.generationCommit", { chainId, generation: 2, key: toB64(key) }), generationCommit(chainId, 2, key));
});

test("operations that need raw device or lock keys are refused", { skip }, () => {
  for (const op of ["cv.createDeviceKeys", "cv.makeDeviceProof", "cv.signDeviceKem", "cv.signItem", "cv.signServerItem", "cv.makeGeneration", "cv.makeGrant", "cv.openKeyringFromDevice", "cv.createLock", "cv.unlock", "cv.sealKeyringText", "cv.openKeyringText"]) {
    assert.throws(() => call(op, { device: {}, passcode: "x" }), { code: "NOT_IN_BROWSER" }, op);
  }
  // However the request spells it.
  const reply = JSON.parse(wasm.call('{"op":"cv.create\\u0044eviceKeys"}'));
  assert.equal(reply.error?.code, "NOT_IN_BROWSER");
});

test("the app's moved functions answer from the core, with the JavaScript copy's errors", { skip }, async () => {
  const { useClientCore, clientCore } = await import("../src/lib/crypto/core.js");
  const ids = await import("../src/lib/crypto/identity.js");
  const keys = await import("../src/lib/crypto/serverKeys.js");
  const owner = await import("../src/lib/crypto/owner.js");
  const a = { user_id: "a".repeat(24), digest: "digest-of-a" };
  const b = { user_id: "b".repeat(24), digest: "digest-of-b" };
  const link = { userId: a.user_id, deviceId: "d".repeat(32), signPub: "c2lnbg==", boxPub: "Ym94", kemPub: "a2Vt", accountDigest: "digest-of-a" };
  const chainId = `${"s".repeat(24)}.l`;
  const startedAt = "2026-11-19T12:00:00.000Z";
  const at = Date.parse(startedAt) + 5 * 3600_000 + 17;
  const key = bytes(32, 5);
  const phrase = generateRecoveryPhrase();
  const answers = () => [
    ids.safetyFingerprint(a.user_id, a.digest), ids.safetyNumber(a, b), ids.linkCode(link),
    keys.stepAt(chainId, startedAt, at), keys.generationCommit(chainId, 2, key),
    owner.privateKeyFromPhrase(phrase), owner.phraseFromPrivateKey(owner.privateKeyFromPhrase(phrase)),
  ];
  useClientCore(null);
  const fromJs = answers();
  useClientCore(wasm);
  try {
    assert.ok(clientCore(), "the core is in use");
    assert.deepEqual(answers(), fromJs, "the core gives the JavaScript copy's answers");
    // A generation's start time can have any number of fractional digits.
    for (const t of ["2026-11-19T12:00:00Z", "2026-11-19T12:00:00.1Z", "2026-11-19T12:00:00.100Z", "2026-11-19T12:00:00.123456Z"]) {
      useClientCore(null);
      const plain = keys.stepAt(chainId, t, at);
      useClientCore(wasm);
      assert.equal(keys.stepAt(chainId, t, at), plain, t);
    }
    // A refusal surfaces as the JavaScript copy's own error class.
    let jsError;
    try { owner.privateKeyFromPhrase("not a phrase"); } catch (e) { jsError = e; }
    useClientCore(null);
    let plainError;
    try { owner.privateKeyFromPhrase("not a phrase"); } catch (e) { plainError = e; }
    assert.ok(plainError, "the JavaScript copy refuses a phrase that isn't one");
    assert.equal(jsError?.constructor, plainError.constructor);
    assert.equal(jsError?.message, plainError.message);
  } finally {
    useClientCore(null);
  }
});

test("step 2: canonical text and signature checks answer from the core", { skip }, async () => {
  const { useClientCore } = await import("../src/lib/crypto/core.js");
  const canon = await import("../src/lib/crypto/canonical.js");
  const prims = await import("../src/lib/crypto/primitives.js");
  const pair = await generateEcdsa(true);
  const pub = await exportRaw(pair.publicKey);
  const text = canonical("voice-hello/v1", ["hello", "ünïcödé"]);
  const sig = await signBytes(pair.privateKey, utf8(text));
  useClientCore(wasm);
  try {
    assert.equal(canon.canonical("voice-hello/v1", ["hello", "ünïcödé"]), text);
    assert.throws(() => canon.canonical("test/v1", ["two\nlines"]), "the JavaScript copy's error for bad text");
    assert.equal(await prims.verifyWithRaw(pub, sig, text), true);
    assert.equal(await prims.verifyWithRaw(pub, sig, `${text}!`), false);
    assert.equal(await prims.verifyWithRaw("not a key", sig, text), false, "an unreadable key is not valid, as before");
    assert.equal(await prims.verifyWithRaw(pub, "not a signature", text), false);
  } finally {
    useClientCore(null);
  }
});

test("step 3: envelopes and keyrings, each reading what the other writes", { skip }, async () => {
  const { useClientCore } = await import("../src/lib/crypto/core.js");
  const app = { ...(await import("../src/lib/crypto/envelope.js")), ...(await import("../src/lib/crypto/keyring.js")) };
  const plainEnv = await import("../packages/secure-net/src/crypto/envelope.js");
  const plainKr = await import("../packages/secure-net/src/crypto/keyring.js");
  const rec = await import("../packages/secure-net/src/crypto/recovery.js");
  const alice = "a".repeat(24);
  const bob = "b".repeat(24);
  const scope = { kind: "message", conversation_id: "c".repeat(24), item_id: "i".repeat(24), sender_id: alice, device_id: "d".repeat(32) };
  const payload = { text: "hello ünïcödé 😀", n: 3, nested: { ok: true } };

  useClientCore(wasm);
  try {
    // A key version from the core is one the JavaScript copy accepts and finds consistent, and back.
    const fromCore = await app.createKeyVersion(1);
    const fromJs = await plainKr.createKeyVersion(1);
    for (const v of [fromCore, fromJs]) {
      const ring = plainKr.newKeyring(alice, v);
      await plainKr.assertKeyringConsistent(ring);
      assert.equal(app.validateKeyring(ring, alice), ring, "the same object comes back");
      await app.assertKeyringConsistent(ring);
    }
    const aliceRing = app.newKeyring(alice, fromCore);
    const bobRing = plainKr.newKeyring(bob, fromJs);
    const aliceV2 = await app.createKeyVersion(2);
    const aliceRing2 = app.withVersion(aliceRing, aliceV2);
    assert.equal(plainKr.latestKey(aliceRing2).version, 2);
    // Refusals keep the JavaScript copy's errors.
    await assert.rejects(app.createKeyVersion(0), /Invalid key version/);
    assert.throws(() => app.withVersion(aliceRing, fromJs), /increase by exactly one/);
    assert.throws(() => app.validateKeyring(aliceRing, bob), /different account/);
    const mismatched = { ...aliceRing, versions: [{ ...fromCore, ecdh_pub: fromJs.ecdh_pub }] };
    await assert.rejects(app.assertKeyringConsistent(mismatched), /mismatched/);

    // Envelopes: post-quantum for Alice, classical for a recipient without a post-quantum key.
    const classical = { ...fromJs };
    delete classical.kem_priv;
    delete classical.kem_pub;
    const bobClassical = plainKr.newKeyring(bob, classical);
    const recipientsFor = (bRing) => [
      { user_id: alice, key_version: 2, ecdh_pub: aliceV2.ecdh_pub, kem_pub: aliceV2.kem_pub },
      { user_id: bob, key_version: 1, ecdh_pub: plainKr.latestKey(bRing).ecdh_pub, kem_pub: plainKr.latestKey(bRing).kem_pub },
    ];
    for (const bRing of [bobRing, bobClassical]) {
      const byCore = await app.encryptEnvelope({ scope, recipients: recipientsFor(bRing), payload });
      const byJs = await plainEnv.encryptEnvelope({ scope, recipients: recipientsFor(bRing), payload });
      for (const env of [byCore, byJs]) {
        assert.deepEqual(await plainEnv.decryptEnvelope({ scope, envelope: env, userId: alice, keyring: aliceRing2 }), payload);
        assert.deepEqual(await app.decryptEnvelope({ scope, envelope: env, userId: bob, keyring: bRing }), payload);
        assert.deepEqual(await app.decryptEnvelope({ scope, envelope: JSON.stringify(env), userId: alice, keyring: aliceRing2 }), payload, "as text too");
      }
      // Moved to another message, it fails, with the JavaScript copy's error class and code.
      const elsewhere = { ...scope, item_id: "j".repeat(24) };
      await assert.rejects(app.decryptEnvelope({ scope: elsewhere, envelope: byCore, userId: bob, keyring: bRing }), (e) => e instanceof plainEnv.EnvelopeError && e.code === "UNWRAP_FAILED");
      await assert.rejects(app.decryptEnvelope({ scope, envelope: byCore, userId: "e".repeat(24), keyring: bRing }), (e) => e instanceof plainEnv.EnvelopeError && e.code === "NOT_ADDRESSED");
      const badKc = { ...byCore, kc: byJs.kc };
      await assert.rejects(app.decryptEnvelope({ scope, envelope: badKc, userId: bob, keyring: bRing }), (e) => e instanceof plainEnv.EnvelopeError && e.code === "KEY_COMMITMENT_FAILED");
    }
    await assert.rejects(app.encryptEnvelope({ scope: { ...scope, kind: "nope" }, recipients: recipientsFor(bobRing), payload }), (e) => e instanceof plainEnv.EnvelopeError && e.code === "BAD_SCOPE");
    await assert.rejects(app.encryptEnvelope({ scope, recipients: [], payload }), (e) => e instanceof plainEnv.EnvelopeError && e.code === "BAD_RECIPIENTS");

    // Sealing a keyring to another device: the JavaScript copy opens what the core seals.
    const box = await generateEcdh(true);
    const device = { device_id: "f".repeat(32), box_pub: await exportRaw(box.publicKey) };
    const kem = kemKeygen();
    for (const kemPub of [null, kem.kem_pub]) {
      const { keyring_version, sealed } = await app.sealKeyringToDevice(aliceRing2, device, kemPub);
      assert.equal(keyring_version, 2);
      const opened = await plainKr.openKeyringFromDevice({ boxPriv: box.privateKey, boxPub: device.box_pub, kemPriv: kemPub ? kem.kem_priv : null, userId: alice, deviceId: device.device_id, keyringVersion: 2, sealed });
      assert.deepEqual(opened, aliceRing2);
    }

    // And to the recovery phrase.
    const phrase = rec.generateRecoveryPhrase();
    const keys = await rec.deriveRecoveryKey(phrase);
    for (const kemPub of ["", keys.kemPublicKey]) {
      const { keyring_version, sealed } = await app.sealKeyringForRecovery(aliceRing2, keys.publicKey, kemPub);
      const opened = await rec.openKeyringWithRecoveryKey({ keys, userId: alice, keyringVersion: keyring_version, recoveryPub: keys.publicKey, recoveryKemPub: kemPub, sealed });
      assert.deepEqual(opened, aliceRing2);
    }
    rec.wipeRecoveryKey(keys);
  } finally {
    useClientCore(null);
  }
});

test("step 4: post-quantum sealing, server keys, item signatures and invite previews", { skip }, async () => {
  const { useClientCore } = await import("../src/lib/crypto/core.js");
  const app = { ...(await import("../src/lib/crypto/kem.js")), ...(await import("../src/lib/crypto/serverKeys.js")) };
  const plain = await import("../packages/secure-net/src/crypto/serverKeys.js");
  const { createDeviceKeys, publicDevice } = await import("../packages/secure-net/src/crypto/device.js");
  const serverId = "s".repeat(24);
  const chainId = plain.channelChain(serverId, "c".repeat(24));

  useClientCore(wasm);
  try {
    // Post-quantum: each opens what the other seals, and a wrong context fails with KemError.
    const kem = kemKeygen();
    const message = utf8("a secret ✓");
    for (const sealed of [await app.kemSeal(kem.kem_pub, message, "ctx"), await kemSeal(kem.kem_pub, message, "ctx")]) {
      assert.deepEqual(await app.kemOpen(kem.kem_priv, sealed, "ctx"), message);
      assert.deepEqual(await kemOpen(kem.kem_priv, sealed, "ctx"), message);
      await assert.rejects(app.kemOpen(kem.kem_priv, sealed, "other"), (e) => e instanceof app.KemError);
    }

    // Ratchets agree byte for byte, and refusals keep the JavaScript copy's errors.
    const key = bytes(32);
    assert.deepEqual(app.ratchetTo(key, chainId, 0, 3, 9), ratchetTo(key, chainId, 0, 3, 9));
    assert.throws(() => app.ratchetTo(key, chainId, 0, 9, 3), (e) => e instanceof plain.ServerKeyError && e.code === "BEFORE_KEY");
    assert.throws(() => app.ratchetTo(bytes(31), chainId, 0, 0, 1), /32 bytes/);

    // Generations: both accept a real one and both refuse a forged one, including odd times.
    const device = await createDeviceKeys("test");
    const signPub = publicDevice(device).sign_pub;
    for (const startedAt of ["2026-12-11T10:00:00.000Z", "2026-12-11T10:00:00.123456Z"]) {
      const { generation } = await plain.makeGeneration({ serverId, chainId, generation: 2, userId: "u".repeat(24), device, startedAt });
      assert.equal(await app.verifyGeneration(generation, signPub), true);
      assert.equal(await plain.verifyGeneration(generation, signPub), true);
      const forged = { ...generation, generation: 3 };
      assert.equal(await app.verifyGeneration(forged, signPub), false);
      assert.equal(await plain.verifyGeneration(forged, signPub), false);
    }

    // Items: what the core encrypts, the JavaScript copy decrypts, and signatures check alike.
    const scope = { kind: "message", server_id: serverId, channel_id: "c".repeat(24), item_id: "i".repeat(24), sender_id: "u".repeat(24), device_id: device.device_id, chain_id: chainId, generation: 0, step: 4 };
    const payload = { text: "hello ünïcödé 😀", n: 3 };
    const envelope = await app.encryptServerItem({ scope, chainKey: key, payload });
    const keys = new plain.ChainKeys();
    keys.add(chainId, 0, 4, key);
    const { chain_id, generation, step, ...base } = scope;
    assert.deepEqual((await plain.decryptServerItem({ base, envelope, keys })).payload, payload);
    await assert.rejects(app.encryptServerItem({ scope: { ...scope, kind: "nope" }, chainKey: key, payload }), (e) => e instanceof plain.ServerKeyError && e.code === "BAD_SCOPE");
    const item = { kind: "message", serverId, channelId: scope.channel_id, itemId: scope.item_id, senderId: scope.sender_id, deviceId: device.device_id, envelopeJson: JSON.stringify(envelope), sentAt: "2026-12-11T10:00:00.000Z" };
    const signature = await plain.signServerItem({ device, ...item });
    assert.equal(await app.verifyServerItem({ signPub, signature, ...item }), true);
    assert.equal(await app.verifyServerItem({ signPub, signature, ...item, itemId: "j".repeat(24) }), false);
    assert.equal(await plain.verifyServerItem({ signPub, signature, ...item, itemId: "j".repeat(24) }), false);

    // Invite previews: each opens what the other seals; a wrong secret gives null on both.
    const preview = { name: "Café club", description: "✓" };
    const secret = plain.newInviteSecret();
    for (const sealed of [await app.sealInvitePreview({ code: "abc", secret, preview }), await plain.sealInvitePreview({ code: "abc", secret, preview })]) {
      assert.deepEqual(await app.openInvitePreview({ code: "abc", secret, sealed }), preview);
      assert.deepEqual(await plain.openInvitePreview({ code: "abc", secret, sealed }), preview);
      assert.equal(await app.openInvitePreview({ code: "abc", secret: "wrong", sealed }), null);
      assert.equal(await plain.openInvitePreview({ code: "abc", secret: "wrong", sealed }), null);
    }
  } finally {
    useClientCore(null);
  }
});
