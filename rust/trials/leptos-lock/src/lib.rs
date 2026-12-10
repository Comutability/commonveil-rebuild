//! A trial of Leptos for Commonveil's interface: the "Passcode lock" section of
//! Settings > Devices and keys, rebuilt beside the React one (docs/LEPTOS_TRIAL.md).
//!
//! It talks to the app through a JavaScript object with the same functions React gets from
//! useSecure(): `lockInfo` (null or `{ idle_minutes }`), and the promises `setPasscode(passcode,
//! minutes)`, `setLockIdle(minutes)`, `removePasscode()` and `lockNow()`. So the key handling
//! stays where it is (WebCrypto, in src/lib/secure); this crate is only the screen.
pub mod rules;

#[cfg(any(target_arch = "wasm32", feature = "native-check"))]
mod screen;

#[cfg(any(target_arch = "wasm32", feature = "native-check"))]
pub use screen::mount_lock_section;
