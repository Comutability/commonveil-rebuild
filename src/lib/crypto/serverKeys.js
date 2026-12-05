// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Steps and generation commitments come from the client core where a build carries it (core.js).
import * as js from "../../../packages/secure-net/src/crypto/serverKeys.js";
import { toB64 } from "../../../packages/secure-net/src/crypto/encoding.js";
import { viaCore } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/serverKeys.js";

export const stepAt = (chainId, startedAt, atMs) =>
  viaCore("stepAt", (c) => c.call("cv.stepAt", { chainId, startedAt, atMs }), () => js.stepAt(chainId, startedAt, atMs));

export const generationCommit = (chainId, generation, keyBytes) =>
  viaCore("generationCommit", (c) => c.call("cv.generationCommit", { chainId, generation, key: toB64(keyBytes) }), () => js.generationCommit(chainId, generation, keyBytes));
