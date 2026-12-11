// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Steps, generation commitments, ratchets, checking generations and item signatures, encrypting
// items and invite previews come from the client core where a build carries it (core.js).
// Decrypting items stays in the JavaScript copy: it updates a ChainKeys cache in place.
import * as js from "../../../packages/secure-net/src/crypto/serverKeys.js";
import { fromB64, toB64 } from "../../../packages/secure-net/src/crypto/encoding.js";
import { viaCore, viaCoreAsync } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/serverKeys.js";

// The core reads times with none or three fractional digits; the JavaScript copy (Date.parse)
// accepts any number, and a generation's started_at can carry any. So the core is given the same
// instant in its form; a time neither can read is passed as it is, and both refuse it.
const coreTime = (t) => (Number.isFinite(Date.parse(t)) ? new Date(Date.parse(t)).toISOString() : t);

export const stepAt = (chainId, startedAt, atMs) =>
  viaCore("stepAt", (c) => c.call("cv.stepAt", { chainId, startedAt: coreTime(startedAt), atMs }), () => js.stepAt(chainId, startedAt, atMs));

export const generationCommit = (chainId, generation, keyBytes) =>
  viaCore("generationCommit", (c) => c.call("cv.generationCommit", { chainId, generation, key: toB64(keyBytes) }), () => js.generationCommit(chainId, generation, keyBytes));

export const ratchetTo = (keyBytes, chainId, generation, fromStep, toStep) =>
  viaCore(
    "ratchetTo",
    (c) => {
      if (!(keyBytes instanceof Uint8Array)) throw new TypeError("Chain keys are bytes");
      return fromB64(c.call("cv.ratchetTo", { key: toB64(keyBytes), chainId, generation, fromStep, toStep }));
    },
    () => js.ratchetTo(keyBytes, chainId, generation, fromStep, toStep),
  );

export const verifyGeneration = (statement, signPub) =>
  viaCoreAsync("verifyGeneration", (c) => c.call("cv.verifyGeneration", { generation: statement, signPub }), () => js.verifyGeneration(statement, signPub));

export const encryptServerItem = ({ scope, chainKey, payload }) =>
  viaCoreAsync(
    "encryptServerItem",
    (c) => {
      if (!(chainKey instanceof Uint8Array)) throw new TypeError("Chain keys are bytes");
      return c.call("cv.encryptServerItem", { scope, chainKey: toB64(chainKey), payload });
    },
    () => js.encryptServerItem({ scope, chainKey, payload }),
  );

export const verifyServerItem = ({ signPub, signature, ...item }) =>
  viaCoreAsync("verifyServerItem", (c) => c.call("cv.verifyServerItem", { signPub, signature, item }), () => js.verifyServerItem({ signPub, signature, ...item }));

export const sealInvitePreview = ({ code, secret, preview }) =>
  viaCoreAsync("sealInvitePreview", (c) => c.call("cv.sealInvitePreview", { code, secret, preview }), () => js.sealInvitePreview({ code, secret, preview }));

export const openInvitePreview = ({ code, secret, sealed }) =>
  viaCoreAsync("openInvitePreview", (c) => c.call("cv.openInvitePreview", { code: String(code), secret: String(secret), sealed: String(sealed) }), () => js.openInvitePreview({ code, secret, sealed }));
