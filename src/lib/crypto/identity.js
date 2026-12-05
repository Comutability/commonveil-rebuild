// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Safety numbers and link codes come from the client core where a build carries it (core.js).
import * as js from "../../../packages/secure-net/src/crypto/identity.js";
import { viaCore } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/identity.js";

export const safetyFingerprint = (userId, digest) =>
  viaCore("safetyFingerprint", (c) => c.call("cv.safetyFingerprint", { userId, digest }), () => js.safetyFingerprint(userId, digest));

export const safetyNumber = (a, b) =>
  viaCore("safetyNumber", (c) => c.call("cv.safetyNumber", { a, b }), () => js.safetyNumber(a, b));

export const linkCode = (link) =>
  viaCore("linkCode", (c) => c.call("cv.linkCode", link), () => js.linkCode(link));
