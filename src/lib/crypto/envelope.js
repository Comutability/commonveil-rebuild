// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// Message envelopes are sealed and opened by the client core where a build carries it (core.js).
// The keyring's private keys are already plain text in the app (it's how keyrings are stored and
// passed between devices), so handing them to the core doesn't expose anything new; device and
// lock keys, which WebCrypto keeps unreadable, never go there.
import * as js from "../../../packages/secure-net/src/crypto/envelope.js";
import { viaCoreAsync } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/envelope.js";

export const encryptEnvelope = ({ scope, recipients, payload }) =>
  viaCoreAsync("encryptEnvelope", (c) => c.call("cv.encryptEnvelope", { scope, recipients, payload }), () => js.encryptEnvelope({ scope, recipients, payload }));

export const decryptEnvelope = ({ scope, envelope, userId, keyring }) =>
  viaCoreAsync("decryptEnvelope", (c) => c.call("cv.decryptEnvelope", { scope, envelope, userId, keyring }), () => js.decryptEnvelope({ scope, envelope, userId, keyring }));
