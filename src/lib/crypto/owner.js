// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Converting between an owner key and its phrase uses the client core where a build carries it (core.js).
import * as js from "../../../packages/secure-net/src/crypto/owner.js";
import { viaCore } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/owner.js";

export const privateKeyFromPhrase = (phrase) =>
  viaCore("privateKeyFromPhrase", (c) => c.call("cv.privateKeyFromPhrase", { phrase }), () => js.privateKeyFromPhrase(phrase));

export const phraseFromPrivateKey = (key) =>
  viaCore("phraseFromPrivateKey", (c) => c.call("cv.phraseFromPrivateKey", { key }), () => js.phraseFromPrivateKey(key));
