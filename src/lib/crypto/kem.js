// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Post-quantum sealing and opening come from the client core where a build carries it (core.js).
import * as js from "../../../packages/secure-net/src/crypto/kem.js";
import { fromB64, toB64 } from "../../../packages/secure-net/src/crypto/encoding.js";
import { viaCoreAsync } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/kem.js";

// WebCrypto takes any buffer; the core takes the bytes as base64.
const bytesOf = (p) => (p instanceof Uint8Array ? p : ArrayBuffer.isView(p) ? new Uint8Array(p.buffer, p.byteOffset, p.byteLength) : new Uint8Array(p));

export const kemSeal = (kemPubB64, plaintext, context) =>
  viaCoreAsync("kemSeal", (c) => c.call("cv.kemSeal", { pub: kemPubB64, plaintext: toB64(bytesOf(plaintext)), context }), () => js.kemSeal(kemPubB64, plaintext, context));

// The seed is already in this page's memory as base64 (it isn't a WebCrypto key), so the core
// sees nothing the JavaScript copy didn't.
export const kemOpen = (kemPrivB64, sealed, context) =>
  viaCoreAsync("kemOpen", (c) => fromB64(c.call("cv.kemOpen", { priv: kemPrivB64, sealed, context })), () => js.kemOpen(kemPrivB64, sealed, context));
