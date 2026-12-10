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
goes through the flow by the fields' labels (turning it on, a mismatched passcode, changing the
lock time, a failed save of the lock time, changing the passcode, turning it off), and records the
Tab order. The results are in
the job summary.

## Size and speed

Measured by CI on each run, in the job summary: the WebAssembly and its JavaScript glue (after
`wasm-opt -Oz`), gzipped, beside the React chunk that holds the same section and the React app's
JavaScript in total; and, in Chromium, the time from opening the page to the section showing.

First run (CI, 10 December 2026, Chromium on GitHub's Linux runner, the demo page with no app around it):

| Measure | Leptos screen | React |
| --- | --- | --- |
| Download, gzipped | 78.6 KB (71.9 KB WebAssembly, 6.7 KB glue) | 583.7 KB: the whole app is one JavaScript file, so this screen can't be measured apart |
| Page open to section visible | 62 ms | not measured: the React screen needs the signed-in app around it |
| WebAssembly load and mount | 14 ms | n/a |
| axe violations, lock off / on | 0 / 0 | not run in this trial |
| Tab order with the lock off | Passcode, Type it again, Lock after, then out of the page (Turn on is disabled until both fields are filled, as in React) | same controls, same order (by reading the code) |

What the numbers say:

- Most of the 78.6 KB is probably Leptos and Rust's runtime, paid once, so more screens would add less each (assumed, not yet measured: a second screen would show it). Even so, the first one costs about an eighth of today's whole React app.
- The bigger finding is on the React side: the app ships as **one 584 KB file**, with no splitting by page. Splitting the React app by route would cut what a first visit downloads without changing framework. That is worth doing whatever is decided about Leptos.
- 62 ms to show the section is fast, but it's a demo page; inside the app, the comparison that matters is with React already loaded, where the Leptos screen would be an extra download.

## What it would take

- **Build:** a second toolchain (the wasm32 target, wasm-bindgen, wasm-opt) for every interface
  change, alongside or instead of Vite.
- **Styles:** the layout uses the app's Tailwind class names, and Tailwind would need to scan
  `.rs` files too. That alone isn't enough: the buttons and fields use short class names
  (`btn-primary`, `btn-ghost`, `input`) that only the trial's own `index.html` styles, while the
  React app styles them through its button and input components. Inside the app, those component
  styles would need porting, or both sides would need shared classes.
- **Mixing:** a Leptos screen can sit inside the React app (mount it into a `div`, as the trial
  does), so a move could go one screen at a time.
- **People:** contributors would need Rust as well as, or instead of, JavaScript. That matters for
  Comutability's aim of open, accessible contribution.

## Recommendation

Proposed, for Michael to decide:

- Keep React for the interface for now. Leptos matched every feature and passed axe, but it adds a
  second runtime (most of 78.6 KB) without a clear gain while React is still loaded.
- Split the React build by route first: it's the size win the trial uncovered, at no framework cost.
- Revisit Leptos (task 88) once the hosted site runs on the Rust server, if sharing code between
  the interface and the Rust core starts to matter more than the larger pool of people who can
  work on a React screen.
