// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Keyrings are made, checked and sealed by the client core where a build carries it (core.js).
// Opening one sent from another device stays in the JavaScript copy: it needs this device's box
// key, which WebCrypto keeps unreadable (the core refuses cv.openKeyringFromDevice).
import * as js from "../../../packages/secure-net/src/crypto/keyring.js";
import { viaCore, viaCoreAsync } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/keyring.js";

export const createKeyVersion = (version) =>
  viaCoreAsync("createKeyVersion", (c) => c.call("cv.createKeyVersion", { version, now: Date.now() }), () => js.createKeyVersion(version));

export const newKeyring = (userId, firstVersion) =>
  viaCore("newKeyring", (c) => c.call("cv.newKeyring", { userId, first: firstVersion }), () => js.newKeyring(userId, firstVersion));

export const withVersion = (keyring, keyVersion) =>
  viaCore("withVersion", (c) => c.call("cv.withVersion", { keyring, keyVersion }), () => js.withVersion(keyring, keyVersion));

/** Checks the keyring and returns it, the same object, as the JavaScript copy does. */
export const validateKeyring = (keyring, expectedUserId) =>
  viaCore("validateKeyring", (c) => (c.call("cv.validateKeyring", { keyring, userId: expectedUserId || null }), keyring), () => js.validateKeyring(keyring, expectedUserId));

export const assertKeyringConsistent = (keyring) =>
  viaCoreAsync("assertKeyringConsistent", (c) => void c.call("cv.assertKeyringConsistent", { keyring }), () => js.assertKeyringConsistent(keyring));

export const sealKeyringToDevice = (keyring, device, kemPub = null) =>
  viaCoreAsync(
    "sealKeyringToDevice",
    (c) => c.call("cv.sealKeyringToDevice", { keyring, device: { device_id: device?.device_id, box_pub: device?.box_pub }, kemPub: kemPub || null }),
    () => js.sealKeyringToDevice(keyring, device, kemPub),
  );

export const sealKeyringForRecovery = (keyring, recoveryPub, recoveryKemPub = "") =>
  viaCoreAsync("sealKeyringForRecovery", (c) => c.call("cv.sealKeyringForRecovery", { keyring, recoveryPub, recoveryKemPub: recoveryKemPub || null }), () => js.sealKeyringForRecovery(keyring, recoveryPub, recoveryKemPub));
