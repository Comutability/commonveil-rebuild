// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Checking a P-256 signature against a raw public key uses the client core where a build carries
// it (core.js). Signing stays in WebCrypto: device keys are non-extractable, and WebAssembly
// memory can't hide a key from page script.
import * as js from "../../../packages/secure-net/src/crypto/primitives.js";
import { clientCore } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/primitives.js";

/** True only if the signature checks out. A key or signature neither side can read is false, as before. */
export async function verifyWithRaw(publicKeyB64, signatureB64, text) {
  const core = clientCore();
  if (!core) return js.verifyWithRaw(publicKeyB64, signatureB64, text);
  let answer;
  try {
    answer = core.call("cv.verifyText", { pub: publicKeyB64, signature: signatureB64, text });
  } catch (coreError) {
    // The core refuses what it can't read; the JavaScript copy calls that "not valid".
    if ((await js.verifyWithRaw(publicKeyB64, signatureB64, text)) === false) return false;
    throw Object.assign(new Error("The client core and the JavaScript copy disagree about verifyWithRaw"), { code: "CORE_DISAGREES", cause: coreError });
  }
  return answer === true;
}
