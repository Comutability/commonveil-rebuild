# Leptos trial: one screen

**Status: a trial, not part of the app.** Nothing here is built into commonveil.online or the
Docker image. It answers one question before anyone plans a move: would Commonveil's interface be
better in Leptos (Rust, compiled to WebAssembly) than in React?

## What was rebuilt

The **Passcode lock** section of Settings > Devices and keys (`LockSection` in
`src/pages/app/Settings.jsx`), as `rust/trials/leptos-lock`. It was chosen because it is small but
has the parts every screen has: a form with checks, two states (lock on, lock off), a select that
saves straight away, buttons that wait on the app, and error and success messages.

The Leptos screen gets the same functions React gets from `useSecure()` (`lockInfo`,
`setPasscode`, `setLockIdle`, `removePasscode`, `lockNow`) as a JavaScript object. So the keys and
the lock itself stay where they are, in WebCrypto: the trial is only the screen.

| | |
| --- | --- |
| Rules (passcode length, the lock-after choices, the messages) | `src/rules.rs`, tested without a browser |
| The screen | `src/screen.rs` |
| A page to try it, with a pretend lock that keeps nothing | `index.html` |
| The checks CI runs in Chromium | `scripts/trials/leptos-lock-check.mjs` |
| The CI job | `.github/workflows/leptos-trial.yml` (runs only when the trial changes) |

## Features

Everything the React section does, the Leptos one does, with the same words: turning the lock on
with a passcode typed twice, the 8-character minimum (counted as JavaScript counts), "lock after"
5 minutes, 15 minutes or 1 hour, changing the passcode, cancelling a change, locking now, turning it
off, the "Encrypting…" state, and the same error and success messages.

Two small differences, both in the trial's favour, which the React screen could also take:

- The passcode hint is tied to its field (`aria-describedby`), so a screen reader reads it.
- The section is labelled by its heading (`aria-labelledby`).

## Accessibility

CI runs axe (WCAG 2.0 A and AA, 2.1 AA and best practice) on the screen with the lock off and on,
goes through the whole flow by the fields' labels, and records the Tab order. The results are in
the job summary.

## Size and speed

Measured by CI on each run, in the job summary: the WebAssembly and its JavaScript glue (after
`wasm-opt -Oz`), gzipped, beside the React chunk that holds the same section and the React app's
JavaScript in total; and, in Chromium, the time from opening the page to the section showing.

Results from the first run are recorded below once it has finished.

## What it would take

- **Build:** a second toolchain (the wasm32 target, wasm-bindgen, wasm-opt) for every interface
  change, alongside or instead of Vite.
- **Styles:** the trial uses the app's Tailwind class names, so inside the app it would look the
  same; Tailwind would need to scan `.rs` files too.
- **Mixing:** a Leptos screen can sit inside the React app (mount it into a `div`, as the trial
  does), so a move could go one screen at a time.
- **People:** contributors would need Rust as well as, or instead of, JavaScript. That matters for
  Comutability's aim of open, accessible contribution.

## Recommendation

Proposed, for Michael to decide: keep React for the interface for now. Revisit only if the measured
size or speed is clearly better, or if sharing code with the Rust core starts to matter more than
the larger pool of people who can work on a React screen.
