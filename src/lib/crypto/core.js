// The client core: Secure Net's Rust code (rust/commonveil-client), compiled to WebAssembly.
//
// The browser app moves onto it one step at a time (rust/README.md, "The client core"). A build
// carries it only when VITE_CLIENT_CORE is "wasm": today that's the self-hosted Docker image, which
// builds it from the same Secure Net commit as the server. The Base44-hosted site keeps the
// JavaScript copy (packages/secure-net) until it moves to the Rust server.
//
// Each function moved so far (see moved.js) calls the core when it's loaded. If the core refuses
// something, the JavaScript copy is asked the same question, so the app sees the same error
// classes as before; if the two disagree, that's an error, never a silent fallback.

// Written out in full: Vite replaces `import.meta.env` and `import.meta.glob` at build time.
// @ts-ignore (Vite's additions to import.meta)
const WANTED = Boolean(import.meta.env && import.meta.env.VITE_CLIENT_CORE === "wasm");
// Vite fills this in at build time: the core's loader in builds that carry it, else nothing.
// (Outside Vite, as in Node.js tests, WANTED is false and it's never evaluated.)
// @ts-ignore (Vite's additions to import.meta)
const BUILD = WANTED ? import.meta.glob("../../../wasm-pkg/web/commonveil_client.js") : {};

let core = null;

/** The loaded core, or null in builds without it. */
export const clientCore = () => core;

/**
 * Load the core before the app starts. In a build that should carry it, a missing or failing core
 * stops the app with an error rather than quietly running the JavaScript copy.
 */
export async function loadClientCore() {
  if (!WANTED || core) return core;
  const load = Object.values(BUILD)[0];
  if (!load) throw new Error("This build should carry the client core (VITE_CLIENT_CORE=wasm), but it doesn't.");
  const mod = await load();
  await mod.default();
  core = wrap(mod);
  return core;
}

/** Use an already loaded module (tests, and Node.js). */
export function useClientCore(mod) {
  core = mod ? wrap(mod) : null;
  return core;
}

function wrap(mod) {
  return {
    version: () => mod.version(),
    secureNetVersion: () => mod.secureNetVersion(),
    /** One call into the core: its answer, or it throws with Secure Net's error code. */
    call(op, request = {}) {
      const reply = JSON.parse(mod.call(JSON.stringify({ op, ...request })));
      if (reply.error) throw Object.assign(new Error(reply.error.message), { code: reply.error.code });
      return reply.ok;
    },
  };
}

/**
 * Answer with the core when it's loaded, otherwise with the JavaScript copy. When the core refuses,
 * the JavaScript copy must refuse too (and its error is the one thrown, so callers keep their
 * error classes); if it answers instead, the two disagree, which is reported, not hidden.
 */
export function viaCore(name, ask, js) {
  if (!core) return js();
  let answer;
  try {
    answer = ask(core);
  } catch (coreError) {
    js(); // throws the JavaScript copy's error, as callers expect
    throw Object.assign(new Error(`The client core and the JavaScript copy disagree about ${name}`), { code: "CORE_DISAGREES", cause: coreError });
  }
  return answer;
}

/**
 * viaCore for the asynchronous functions (envelopes and keyrings). The core answers at once; the
 * JavaScript copy returns a promise, so a refusal is checked by awaiting it.
 */
export async function viaCoreAsync(name, ask, js) {
  if (!core) return js();
  let answer;
  try {
    answer = ask(core);
  } catch (coreError) {
    await js(); // throws the JavaScript copy's error, as callers expect
    throw Object.assign(new Error(`The client core and the JavaScript copy disagree about ${name}`), { code: "CORE_DISAGREES", cause: coreError });
  }
  return answer;
}
