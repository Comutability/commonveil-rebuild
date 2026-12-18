// Moved to Secure Net, the protocol library Commonveil is built on (packages/secure-net).
// The canonical text that signatures cover comes from the client core where a build carries it (core.js).
import * as js from "../../../packages/secure-net/src/crypto/canonical.js";
import { viaCore } from "./core.js";

export * from "../../../packages/secure-net/src/crypto/canonical.js";

export const canonical = (context, fields) =>
  viaCore("canonical", (c) => c.call("cv.canonical", { context, fields }), () => js.canonical(context, fields));
